#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/conf_engine.sh
# Purpose: Generate and validate *.conf files based on server.conf.example,
#          strictly preserving identical comments, whitespace, and docstrings.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_CONF_ENGINE_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_CONF_ENGINE_LOADED=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/common.sh"

render_conf_preserving_comments() {
    local template_file="$1"
    local output_file="$2"
    local overrides_json="${3:-}"

    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Template file not found: ${template_file}"
    fi

    local out_dir
    out_dir="$(dirname "${output_file}")"
    if [[ ! -d "${out_dir}" ]]; then
        mkdir -p "${out_dir}"
    fi

    # Pass overrides JSON via fd 3 (never argv, never world-readable temp file)
    # to avoid /proc/<pid>/cmdline secret exposure and heredoc stdin collision.
    if [[ -n "${overrides_json}" ]]; then
        _run_conf_renderer "${template_file}" "${output_file}" 3<<< "${overrides_json}"
    else
        _run_conf_renderer "${template_file}" "${output_file}" 3<<< "{}"
    fi
}

_run_conf_renderer() {
    local template_file="$1"
    local output_file="$2"

    python3 - "${template_file}" "${output_file}" << 'PYEOF'
import json
import os
import re
import secrets
import sys

template_file = sys.argv[1]
output_file = sys.argv[2]
with os.fdopen(3, "r", encoding="utf-8") as jf:
    overrides_raw = jf.read()

try:
    overrides = json.loads(overrides_raw) if overrides_raw.strip() else {}
except Exception as e:
    sys.stderr.write(f"Invalid JSON overrides: {e}\n")
    sys.exit(1)

if not isinstance(overrides, dict):
    sys.stderr.write("Invalid JSON overrides: expected an object mapping keys to values.\n")
    sys.exit(1)

with open(template_file, "r", encoding="utf-8") as f:
    lines = f.readlines()

output_lines = []
known_keys = set()
var_pattern = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([\"']?)(.*?)([\"']?)(\s*#.*)?$")

for line in lines:
    stripped = line.strip()
    if stripped and not stripped.startswith("#"):
        m = var_pattern.match(stripped)
        if m:
            known_keys.add(m.group(1))

unknown_keys = sorted(k for k in overrides.keys() if k not in known_keys)
if unknown_keys:
    sys.stderr.write(f"Unknown configuration key(s) not present in template: {', '.join(unknown_keys)}\n")
    sys.exit(1)

# Validate no control chars / newlines in override values
for k, v in overrides.items():
    v_str = str(v)
    if any(ch in v_str for ch in ("\n", "\r", "\0")):
        sys.stderr.write(f"Invalid control character or newline in value for key '{k}'.\n")
        sys.exit(1)

def escape_double_quoted(val):
    bt = chr(96)
    return (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace(bt, "\\" + bt)
    )

for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        output_lines.append(line)
        continue

    match = var_pattern.match(stripped)
    if match:
        key = match.group(1)
        open_quote = match.group(2)
        inline_comment = match.group(5) or ""

        if key in overrides:
            new_val_str = str(overrides[key])
            # Preserve literal '$' in password hashes using single quotes when safe
            if (
                key == "TARGET_ADMIN_PASSWORD_HASH"
                or new_val_str.startswith(("$6$", "$y$"))
            ) and new_val_str and "'" not in new_val_str:
                new_line = f"{key}='{new_val_str}'{inline_comment}\n"
            elif open_quote or not new_val_str.isdigit():
                escaped = escape_double_quoted(new_val_str)
                new_line = f'{key}="{escaped}"{inline_comment}\n'
            else:
                new_line = f"{key}={new_val_str}{inline_comment}\n"
            output_lines.append(new_line)
        else:
            output_lines.append(line)
    else:
        output_lines.append(line)

# Atomic write with 0600 permissions from file creation (zero 0644 TOCTOU window)
out_dir = os.path.dirname(os.path.abspath(output_file)) or "."
os.makedirs(out_dir, exist_ok=True)
tmp_path = os.path.join(out_dir, f".tmp-conf-{os.getpid()}-{secrets.token_hex(8)}")
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(output_lines)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, output_file)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

verify_conf_comment_fidelity() {
    local template_file="$1"
    local target_conf="$2"

    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Template file does not exist: ${template_file}"
    fi
    if [[ ! -f "${target_conf}" ]]; then
        log_fatal "Target conf does not exist: ${target_conf}"
    fi

    python3 -c "
import sys

template_file = sys.argv[1]
target_conf = sys.argv[2]

with open(template_file, 'r', encoding='utf-8') as f:
    t_lines = f.readlines()

with open(target_conf, 'r', encoding='utf-8') as f:
    c_lines = f.readlines()

t_comments = [line for line in t_lines if line.strip().startswith('#') or not line.strip()]
c_comments = [line for line in c_lines if line.strip().startswith('#') or not line.strip()]

if len(t_comments) != len(c_comments):
    sys.stderr.write(f'Comment line count mismatch: template={len(t_comments)}, target={len(c_comments)}\n')
    sys.exit(1)

for idx, (t, c) in enumerate(zip(t_comments, c_comments, strict=True)):
    if t != c:
        sys.stderr.write(f'Comment divergence at comment index {idx}:\n  Template: {repr(t)}\n  Target  : {repr(c)}\n')
        sys.exit(1)

sys.exit(0)
" "${template_file}" "${target_conf}"
}
