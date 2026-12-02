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
    local overrides_json="$3"

    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Template file not found: ${template_file}"
    fi

    local out_dir
    out_dir="$(dirname "${output_file}")"
    if [[ ! -d "${out_dir}" ]]; then
        mkdir -p "${out_dir}"
    fi

    python3 -c "
import sys, json, re

template_file = sys.argv[1]
output_file = sys.argv[2]
overrides_raw = sys.argv[3]

try:
    overrides = json.loads(overrides_raw)
except Exception as e:
    sys.stderr.write(f'Invalid JSON overrides: {e}\n')
    sys.exit(1)

with open(template_file, 'r', encoding='utf-8') as f:
    lines = f.readlines()

output_lines = []
assigned_keys = set()

var_pattern = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)=([\"\']?)(.*?)([\"\']?)(\s*#.*)?$')

for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith('#'):
        output_lines.append(line)
        continue

    match = var_pattern.match(stripped)
    if match:
        key = match.group(1)
        open_quote = match.group(2)
        val = match.group(3)
        close_quote = match.group(4)
        inline_comment = match.group(5) or ''

        if key in overrides:
            assigned_keys.add(key)
            new_val = overrides[key]
            new_val_str = str(new_val)
            dollar = chr(36)
            squote = chr(39)
            # Preserve literal '$' in password hashes by using single quotes when safe
            if (key == 'TARGET_ADMIN_PASSWORD_HASH' or new_val_str.startswith((dollar + '6' + dollar, dollar + 'y' + dollar))) and new_val_str and squote not in new_val_str:
                quote = squote
            elif open_quote or not new_val_str.isdigit():
                quote = '\"'
            else:
                quote = ''
            new_line = f'{key}={quote}{new_val}{quote}{inline_comment}\n'
            output_lines.append(new_line)
        else:
            output_lines.append(line)
    else:
        output_lines.append(line)

with open(output_file, 'w', encoding='utf-8') as f:
    f.writelines(output_lines)

# Set secure permissions (0600) for generated conf
import os
os.chmod(output_file, 0o600)
" "${template_file}" "${output_file}" "${overrides_json}"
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

for idx, (t, c) in enumerate(zip(t_comments, c_comments)):
    if t != c:
        sys.stderr.write(f'Comment divergence at comment index {idx}:\n  Template: {repr(t)}\n  Target  : {repr(c)}\n')
        sys.exit(1)

sys.exit(0)
" "${template_file}" "${target_conf}"
}
