#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-inline-python.sh
# Purpose: Extract all inline python3 heredoc and '-c' blocks from tracked
#          shell scripts, templates, GitHub Actions workflows, and git hooks,
#          then run fail-closed AST syntax validation and Ruff (E,F,B,S) SAST.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

TARGET_ROOT=""
INCLUDE_UNTRACKED=false

usage() {
    cat << EOF
Usage: ${0##*/} [OPTIONS]

Options:
  --path <dir>          Directory to scan (default: repository root)
  --include-untracked   Include untracked non-ignored files when scanning a git repo
  -h, --help            Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --path)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                log_error "Missing directory for --path"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            TARGET_ROOT="$2"
            shift 2
            ;;
        --include-untracked)
            INCLUDE_UNTRACKED=true
            shift 1
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

if [[ -z "${TARGET_ROOT}" ]]; then
    TARGET_ROOT="$(get_repo_root)"
fi

if [[ ! -d "${TARGET_ROOT}" ]]; then
    log_fatal "Target path does not exist: ${TARGET_ROOT}"
fi

RUFF_BIN=""
if command -v ruff > /dev/null 2>&1; then
    RUFF_BIN="$(command -v ruff)"
elif [[ -x "${HOME}/.local/bin/ruff" ]]; then
    RUFF_BIN="${HOME}/.local/bin/ruff"
else
    log_fatal "ruff is required for inline Python SAST (fail-closed). See README.md Section 8 / CONTRIBUTING.md."
fi

log_info "Scanning inline python3 blocks under ${TARGET_ROOT} (ruff: $("${RUFF_BIN}" --version))..."

python3 - "${TARGET_ROOT}" "${RUFF_BIN}" "${INCLUDE_UNTRACKED}" << 'PYEOF'
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

GIT_BIN = shutil.which("git") or "/usr/bin/git"

target_root = os.path.abspath(sys.argv[1])
ruff_bin = sys.argv[2]
include_untracked = sys.argv[3] == "true"

def list_candidate_files(root):
    # Prefer git ls-files when scanning a git repository so untracked noise is skipped unless requested.
    git_check = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", root, "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
    )
    if git_check.returncode == 0:
        ls_cmd = [GIT_BIN, "-C", root, "ls-files"]
        if include_untracked:
            ls_cmd.extend(["--cached", "--others", "--exclude-standard"])
        res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
            ls_cmd,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            sys.stderr.write(f"ERROR: git ls-files failed in {root}\n")
            sys.exit(1)
        rel_files = [ln for ln in res.stdout.splitlines() if ln]
    else:
        rel_files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git", "coverage", "__pycache__")]
            for fn in filenames:
                rel_files.append(os.path.relpath(os.path.join(dirpath, fn), root))

    out = []
    for rel in sorted(set(rel_files)):
        norm = rel.replace("\\", "/")
        if norm.endswith((".sh", ".sh.template", ".yml", ".yaml")) or norm.startswith(".agents/hooks/git-hooks/"):
            full = os.path.join(root, rel)
            if os.path.isfile(full):
                out.append((norm, full))
    return out

HEREDOC_START_RE = re.compile(
    r"\bpython3?\b[^\n]*<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?(?:\s|$|[|&;<>])"
)
DASH_C_RE = re.compile(
    r"\bpython3?\s+(?:-[A-Za-z]+\s+)*-c\s+"
)

def extract_shell_quoted_arg(text, start_idx):
    """Extract a single-quoted, double-quoted, or adjacent concatenated shell arg starting at start_idx."""
    n = len(text)
    if start_idx >= n:
        return None
    i = start_idx
    quote = text[i]
    if quote == "'":
        i += 1
        buf = []
        while i < n:
            if text[i] == "'":
                return "".join(buf)
            buf.append(text[i])
            i += 1
        return None
    if quote == '"':
        i += 1
        buf = []
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt in ('"', "\\", "$", chr(96)):
                    buf.append(nxt)
                    i += 2
                    continue
                if nxt == "\n":
                    i += 2
                    continue
            if ch == '"':
                # Skip snippets that contain complex bash interpolation in double-quoted -c
                val = "".join(buf)
                return val
            buf.append(ch)
            i += 1
        return None
    return None

def extract_blocks_from_file(rel_path, full_path):
    with open(full_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    blocks = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        stripped = line.lstrip()
        if stripped.startswith("#"):
            i += 1
            continue

        # 1. Check heredoc python3 ... << 'DELIM'
        hm = HEREDOC_START_RE.search(line)
        if hm:
            delim = hm.group(1)
            # Determine if this heredoc starts on the next line (avoid matching inline docs/regex strings)
            start_line = i + 2  # 1-indexed first line of body
            body_lines = []
            j = i + 1
            found_end = False
            while j < total:
                cand = lines[j].rstrip("\r\n")
                if cand.strip() == delim:
                    found_end = True
                    break
                body_lines.append(lines[j])
                j += 1
            # Skip non-heredoc regex/comment matches that have no closing delimiter
            if found_end and body_lines:
                code = textwrap.dedent("".join(body_lines))
                # Only treat as Python if it looks like a real script block (avoid bash EOF docs mentioning python3)
                if not (rel_path.endswith(".sh") and "python3" not in line.split("<<", 1)[0]):
                    blocks.append((rel_path, start_line, "heredoc", code))
                i = j + 1
                continue

        # 2. Check inline python3 -c '...' / python3 -c "..."
        cm = DASH_C_RE.search(line)
        if cm:
            # Skip matches inside prose strings (echo/log/printf/grep/assert/comment) unless it's a real command substitution or call
            prefix = line[:cm.start()].lstrip()
            if not re.match(r"^(echo|printf|log_|assert_|#|.*['\"]python3)", prefix):
                rest_all = "".join(lines[i:])
                arg_start = cm.end()
                snippet = extract_shell_quoted_arg(rest_all, arg_start)
                if snippet is not None and snippet.strip():
                    # Ignore snippets containing intentional bash concatenation artifacts (e.g., "+ sys.argv[1] +" inside double quotes)
                    if rest_all[arg_start:arg_start + 1] == '"' and "$(" in snippet:
                        skipped_double_quoted.append(f"{rel_path}:{i + 1}")
                    else:
                        blocks.append((rel_path, i + 1, "-c", textwrap.dedent(snippet)))
        i += 1
    return blocks

candidates = list_candidate_files(target_root)
all_blocks = []
skipped_double_quoted = []
for rel, full in candidates:
    # Skip self-test regex strings inside audit-inline-python.sh
    all_blocks.extend(extract_blocks_from_file(rel, full))
if skipped_double_quoted:
    sys.stderr.write(
        f"[WARN] Skipped {len(skipped_double_quoted)} complex double-quoted python3 -c block(s): "
        + ", ".join(skipped_double_quoted)
        + "\n"
    )

# Also skip blocks in test fixtures where a snippet is deliberately invalid syntax only if path isn't targeted
if not all_blocks:
    sys.stderr.write(f"ERROR: Zero inline python3 blocks found under '{target_root}' (fail-closed parser check).\n")
    sys.exit(1)

syntax_errors = []
ruff_targets = {}

with tempfile.TemporaryDirectory(prefix="inline-py-audit-") as tmpdir:
    for idx, (rel, start_line, kind, code) in enumerate(all_blocks):
        if kind == "-c" and not code.endswith("\n"):
            code += "\n"
        # Syntax check via ast.parse
        try:
            ast.parse(code, filename=f"{rel}:{start_line}")
        except SyntaxError as exc:
            err_line = start_line + (exc.lineno or 1) - 1
            syntax_errors.append(f"{rel}:{err_line}: SyntaxError: {exc.msg}")
            continue

        fname = os.path.join(tmpdir, f"blk_{idx:04d}.py")
        with open(fname, "w", encoding="utf-8") as out:
            out.write(code)
        ruff_targets[fname] = (rel, start_line, kind)

    ruff_issues = []
    if ruff_targets:
        cmd = [
            ruff_bin,
            "check",
            "--no-cache",
            "--isolated",
            "--output-format",
            "json",
            "--select",
            "E,F,B,S",
            "--ignore",
            "E501",
            "--target-version",
            "py310",
            tmpdir,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)  # noqa: S603  # justified: validated ruff binary with fixed argv list, shell=False
        if res.returncode not in (0, 1):
            sys.stderr.write(f"ERROR: ruff failed unexpectedly (rc={res.returncode}): {res.stderr}\n")
            sys.exit(1)
        try:
            findings = json.loads(res.stdout or "[]")
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"ERROR: Failed to parse ruff JSON output: {exc}\n{res.stdout}\n")
            sys.exit(1)
        for item in findings:
            fpath = item.get("filename", "")
            rel, start_line, kind = ruff_targets.get(fpath, (os.path.basename(fpath), 1, "?"))
            loc = item.get("location", {})
            row = start_line + max(int(loc.get("row", 1)) - 1, 0)
            col = int(loc.get("column", 1))
            code_id = item.get("code", "UNKNOWN")
            msg = item.get("message", "")
            ruff_issues.append(f"{rel}:{row}:{col}: [{code_id}] ({kind}) {msg}")

print(f"Files scanned  : {len(candidates)}")
print(f"Blocks scanned : {len(all_blocks)}")

if syntax_errors:
    sys.stderr.write(f"\nERROR: Found {len(syntax_errors)} Python syntax error(s):\n")
    for e in syntax_errors:
        sys.stderr.write(f"  - {e}\n")

if ruff_issues:
    sys.stderr.write(f"\nERROR: Found {len(ruff_issues)} Ruff (E,F,B,S) issue(s):\n")
    for issue in ruff_issues:
        sys.stderr.write(f"  - {issue}\n")

if syntax_errors or ruff_issues:
    sys.exit(1)

print("Inline Python AST + Ruff (E,F,B,S) audit PASSED with 0 findings.")
PYEOF
