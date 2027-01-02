#!/bin/bash
# ==============================================================================
# .agents/scripts/generate-test-conf.sh
# Purpose: Generates test configuration files from config/server.conf.example,
#          ensuring 100% identical comments, formatting, and sections.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/conf_engine.sh
source "${SCRIPT_DIR}/lib/conf_engine.sh"

REPO_ROOT="$(get_repo_root)"
DEFAULT_TEMPLATE="${REPO_ROOT}/config/server.conf.example"

TEMPLATE_FILE="${DEFAULT_TEMPLATE}"
OUTPUT_FILE=""
declare -A OVERRIDES_MAP=()

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -t, --template <path>   Path to template (default: config/server.conf.example)
  -o, --output <path>     Target output .conf file (required)
  -s, --set KEY=VALUE     Override configuration variable (can be repeated)
  -j, --json <json_str>   Pass overrides as JSON string
      --json-stdin        Read JSON overrides from stdin (preferred for secrets; zero argv exposure)
  -f, --file <kv_file>    Load key=value overrides from file (preserves '#', quotes, spaces)
  -h, --help              Show this help message

Example:
  $0 --output tests/conf/ubuntu24.conf --set SERVER_IP=203.0.113.10 --set SSH_PORT=22
EOF
    exit "${exit_code}"
}

OVERRIDES_JSON="{}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t | --template)
            TEMPLATE_FILE="$2"
            shift 2
            ;;
        -o | --output)
            OUTPUT_FILE="$2"
            shift 2
            ;;
        -s | --set)
            key_val="$2"
            key="${key_val%%=*}"
            val="${key_val#*=}"
            OVERRIDES_MAP["${key}"]="${val}"
            shift 2
            ;;
        -j | --json)
            OVERRIDES_JSON="$2"
            shift 2
            ;;
        --json-stdin)
            OVERRIDES_JSON="$(cat)"
            shift 1
            ;;
        -f | --file)
            kv_file="$2"
            if [[ -f "${kv_file}" ]]; then
                OVERRIDES_JSON="$(
                    python3 - "${kv_file}" 3<<< "${OVERRIDES_JSON}" << 'PYEOF'
import json
import os
import re
import sys

kv_path = sys.argv[1]
with os.fdopen(3, "r", encoding="utf-8") as jf:
    data = json.load(jf)

pat = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
with open(kv_path, "r", encoding="utf-8") as f:
    for raw in f:
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            continue
        key, rhs = m.group(1), m.group(2).strip()
        if len(rhs) >= 2 and rhs[0] == "'" and rhs[-1] == "'":
            val = rhs[1:-1]
        elif len(rhs) >= 2 and rhs[0] == '"' and rhs[-1] == '"':
            inner = rhs[1:-1]
            # Unescape double-quoted shell escapes preserving literal '#'
            out = []
            i = 0
            while i < len(inner):
                if inner[i] == "\\" and i + 1 < len(inner):
                    out.append(inner[i + 1])
                    i += 2
                else:
                    out.append(inner[i])
                    i += 1
            val = "".join(out)
        else:
            val = rhs
        data[key] = val
print(json.dumps(data))
PYEOF
                )"
            else
                log_fatal "Overrides file not found: ${kv_file}"
            fi
            shift 2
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

if [[ -z "${OUTPUT_FILE}" ]]; then
    log_fatal "Output file path is required. Use --output <path>."
fi

if [[ ${#OVERRIDES_MAP[@]} -gt 0 ]]; then
    # Merge map into JSON safely preserving spaces and empty values (base JSON via fd 3)
    kv_pairs=()
    for k in "${!OVERRIDES_MAP[@]}"; do
        kv_pairs+=("${k}" "${OVERRIDES_MAP[$k]}")
    done
    OVERRIDES_JSON="$(
        python3 - "${kv_pairs[@]}" 3<<< "${OVERRIDES_JSON}" << 'PYEOF'
import json
import os
import sys

with os.fdopen(3, "r", encoding="utf-8") as jf:
    data = json.load(jf)
args = sys.argv[1:]
for k, v in zip(args[0::2], args[1::2], strict=True):
    data[k] = v
print(json.dumps(data))
PYEOF
    )"
fi

log_info "Rendering configuration from template: ${TEMPLATE_FILE}"
render_conf_preserving_comments "${TEMPLATE_FILE}" "${OUTPUT_FILE}" "${OVERRIDES_JSON}"

log_info "Verifying comment fidelity with template..."
if verify_conf_comment_fidelity "${TEMPLATE_FILE}" "${OUTPUT_FILE}"; then
    log_success "Generated configuration: ${OUTPUT_FILE} (100% comment and structure fidelity confirmed)"
else
    log_fatal "Generated configuration failed comment fidelity check against template!"
fi
