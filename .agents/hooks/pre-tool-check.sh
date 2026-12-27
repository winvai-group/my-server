#!/bin/bash
# ==============================================================================
# .agents/hooks/pre-tool-check.sh
# Purpose: Fail-closed Antigravity PreToolUse hook guarding run_command,
#          write_file, edit_file, and read_file against gatekeeper bypasses,
#          credential leaks, and unauthorized governance edits.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Read JSON payload from stdin
PAYLOAD="$(cat)"

python3 - "${PAYLOAD}" "${REPO_ROOT}" << 'PYEOF'
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

GIT_BIN = shutil.which("git") or "/usr/bin/git"

payload_raw = sys.argv[1]
repo_root = sys.argv[2]
gatekeeper_script = os.path.join(repo_root, ".agents/scripts/gatekeeper-main.sh")

def deny(reason):
    print(json.dumps({"decision": "deny", "reason": reason}))
    sys.exit(0)

def allow():
    print(json.dumps({"decision": "allow"}))
    sys.exit(0)

try:
    payload = json.loads(payload_raw)
except Exception as exc:
    deny(f"FAIL-CLOSED: Malformed PreToolUse JSON payload ({exc}).")

if not isinstance(payload, dict):
    deny("FAIL-CLOSED: PreToolUse payload must be a JSON object.")

tool_call = payload.get("toolCall", {})
if not isinstance(tool_call, dict):
    deny("FAIL-CLOSED: Invalid toolCall structure.")

tool_name = tool_call.get("name", "run_command")
args = tool_call.get("args", {})
if not isinstance(args, dict):
    deny("FAIL-CLOSED: Invalid toolCall.args structure.")

# ------------------------------------------------------------------------------
# Guard file tools (write_file, edit_file, read_file)
# ------------------------------------------------------------------------------
def norm_path(p):
    return os.path.normpath(p).replace("\\", "/") if p else ""

def is_protected_write_path(path):
    np = norm_path(path)
    protected_markers = (
        ".agents/knowledge/os-matrix-state.json",
        ".agents/knowledge/os-matrix-state.json.asc",
        ".agents/knowledge/matrix-profiles.json",
        ".github/matrix-attestor-pubkey.asc",
        "/.agents/hooks/",
        "/.agents/rules/",
    )
    for marker in protected_markers:
        if np.endswith(marker.lstrip("/")) or marker in np:
            return True
    return False

def is_sensitive_read_path(path):
    np = norm_path(path)
    base = os.path.basename(np)
    # Private config/*.conf files (allow *.example templates)
    if re.search(r"(^|/)config/(.+/)?[^/]+\.conf$", np):
        return True
    if base == "hosts.yml":
        return True
    if base.endswith((".pem", ".key")):
        return True
    if re.match(r"^id_(ed25519|rsa|ecdsa|dsa)$", base):
        return True
    return False

if tool_name in ("write_file", "edit_file"):
    target_path = args.get("Path", "")
    if is_protected_write_path(target_path):
        deny(f"BLOCKED BY GOVERNANCE GUARD: Modifying protected file '{target_path}' requires explicit human policy approval.")
    allow()

if tool_name == "read_file":
    target_path = args.get("Path", "")
    if is_sensitive_read_path(target_path):
        deny(f"BLOCKED BY SECRET GUARD: Reading private credential/config file '{target_path}' is prohibited.")
    allow()

# ------------------------------------------------------------------------------
# Guard run_command (fail-closed)
# ------------------------------------------------------------------------------
cmd = args.get("CommandLine", "")
if not isinstance(cmd, str):
    deny("FAIL-CLOSED: CommandLine must be a string.")

def get_current_branch(repo_dir):
    res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_dir, "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    return res.stdout.strip()

# Static bypass patterns blocked unconditionally
BACKTICK = chr(96)
BLOCKED_PATTERNS = [
    (r"\$\([^)]*\bgit\b[^)]*\bpush\b", "Command substitution invoking 'git push' is blocked."),
    (rf"{re.escape(BACKTICK)}[^{BACKTICK}]*\bgit\b[^{BACKTICK}]*\bpush\b", "Backtick substitution invoking 'git push' is blocked."),
    (r"(^|[;&|\s(])eval\s+", "Use of 'eval' is blocked by security policy."),
    (r"(^|[;&|\s(])(ba)?sh\s+(-[a-zA-Z]*c|--command)\b", "Inline 'sh -c' / 'bash -c' execution is blocked by security policy."),
    (r"\bALLOW_MAIN_COMMIT\s*=", "ALLOW_MAIN_COMMIT bypass is prohibited."),
    (r"\bRELEASE_ALLOW_NON_MAIN_TAG\s*=", "RELEASE_ALLOW_NON_MAIN_TAG bypass is prohibited."),
    (r"--skip-gatekeeper\b", "--skip-gatekeeper bypass is prohibited."),
    (r"--no-verify\b", "--no-verify hook bypass is prohibited."),
    (r"\bgh\s+pr\s+merge\b", "Automated 'gh pr merge' is prohibited; PR merges require human review."),
    (r"\brm\b[^;&|\n]*(os-matrix-state\.json(\.asc)?|matrix-attestor-pubkey\.asc)\b", "Deleting matrix state, attestation signature, or attestor pubkey is prohibited."),
    (r"\b(cat|grep|egrep|fgrep|rg|head|tail|less|more|awk|sed|python3?)\b[^;&|\n]*(hosts\.yml|\bconfig/([^\s'\"]*/)?[^/\s'\"]*\.conf(\s|$|['\";|&]))", "Direct inspection of private config/*.conf or hosts.yml is prohibited."),
    (r"\bgh\s+auth\s+token\b", "Printing 'gh auth token' is strictly prohibited (Rule 09)."),
]

for pattern, msg in BLOCKED_PATTERNS:
    if re.search(pattern, cmd):
        deny(f"BLOCKED BY SECURITY GUARD: {msg}")

def split_shell_segments(command_line):
    normalized = re.sub(r"\\\r?\n", " ", command_line)
    segments, buf = [], []
    in_single = in_double = escaped = False
    i = 0
    while i < len(normalized):
        ch = normalized[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if normalized[i:i + 2] in ("&&", "||"):
                segments.append("".join(buf))
                buf = []
                i += 2
                continue
            if ch in (";", "\n", "|"):
                segments.append("".join(buf))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        segments.append("".join(buf))
    return segments

def inspect_git_push(command_line, repo_dir):
    segments = split_shell_segments(command_line)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            deny("FAIL-CLOSED: Could not safely parse shell command segment.")
        if not tokens:
            continue

        git_idx = None
        for i, tok in enumerate(tokens):
            if tok == "git" or tok.endswith("/git"):
                git_idx = i
                break
        if git_idx is None:
            continue

        i = git_idx + 1
        subcmd = None
        sub_idx = None
        while i < len(tokens):
            t = tokens[i]
            if t in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            subcmd = t
            sub_idx = i
            break

        if subcmd != "push":
            continue

        push_args = tokens[sub_idx + 1:]
        positional = []
        has_all_or_mirror = False
        has_force = False
        skip_next = False
        for arg in push_args:
            if skip_next:
                skip_next = False
                continue
            if arg in ("-o", "--push-option", "--receive-pack", "--exec", "--repo"):
                skip_next = True
                continue
            if arg in ("--all", "--mirror"):
                has_all_or_mirror = True
                continue
            if arg in ("-f", "--force", "--force-with-lease") or arg.startswith("--force-with-lease="):
                has_force = True
                continue
            if arg.startswith("-"):
                continue
            positional.append(arg)

        if has_force:
            return "FORCE_PUSH"
        if has_all_or_mirror:
            return "MAIN"

        for arg in positional:
            # Block deleting protected branches (:develop, :main)
            if arg.startswith(":") and arg[1:] in ("main", "develop", "refs/heads/main", "refs/heads/develop"):
                return "DELETE_PROTECTED"
            clean = arg.lstrip("+")
            if ":" in clean:
                _src, dst = clean.split(":", 1)
                if dst in ("main", "refs/heads/main"):
                    return "MAIN"
                if dst.startswith("refs/tags/v") or re.match(r"^v\d", dst):
                    return "TAG"
            elif clean in ("main", "refs/heads/main"):
                return "MAIN"
            elif clean.startswith("refs/tags/v") or re.match(r"^v\d", clean):
                return "TAG"

        if len(positional) <= 1:
            branch = get_current_branch(repo_dir)
            if branch is None:
                deny("FAIL-CLOSED: Unable to determine current git branch via 'git rev-parse'.")
            if branch == "main":
                return "MAIN"

    return None

push_kind = inspect_git_push(cmd, repo_root)
if push_kind == "FORCE_PUSH":
    deny("BLOCKED BY SECURITY GUARD: Force pushes (--force / --force-with-lease) are blocked by policy.")
if push_kind == "DELETE_PROTECTED":
    deny("BLOCKED BY SECURITY GUARD: Deleting protected branches ('main'/'develop') is prohibited.")
if push_kind == "TAG":
    deny("BLOCKED BY RELEASE GUARD: Pushing release tags ('v*') requires human release verification.")
if push_kind == "MAIN":
    if not os.path.isfile(gatekeeper_script) or not os.access(gatekeeper_script, os.X_OK):
        deny("FAIL-CLOSED: gatekeeper-main.sh is missing or not executable.")
    res = subprocess.run([gatekeeper_script, "--branch", "main"], cwd=repo_root, capture_output=True, text=True)  # noqa: S603  # justified: validated repo gatekeeper script, shell=False
    if res.returncode != 0:
        deny(
            "BLOCKED BY GATEKEEPER: Both Ubuntu LTS targets (24.04 & 26.04 Docker + VMware E2E) "
            "must pass before pushing to branch main.\n" + res.stdout
        )

allow()
PYEOF
