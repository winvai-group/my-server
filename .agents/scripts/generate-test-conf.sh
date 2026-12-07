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
  -f, --file <kv_file>    Load key=value overrides from file
  -h, --help              Show this help message

Example:
  $0 --output tests/conf/ubuntu24.conf --set SERVER_IP=192.168.1.50 --set SSH_PORT=22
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
        -f | --file)
            kv_file="$2"
            if [[ -f "${kv_file}" ]]; then
                while IFS='=' read -r k v || [[ -n "$k" ]]; do
                    [[ -z "$k" || "$k" =~ ^# ]] && continue
                    k="$(echo "$k" | xargs)"
                    v="$(echo "$v" | xargs | sed -e 's/^"//' -e 's/"$//')"
                    OVERRIDES_MAP["${k}"]="${v}"
                done < "${kv_file}"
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
    # Merge map into JSON safely preserving spaces and empty values
    kv_pairs=()
    for k in "${!OVERRIDES_MAP[@]}"; do
        kv_pairs+=("${k}" "${OVERRIDES_MAP[$k]}")
    done
    OVERRIDES_JSON="$(python3 -c '
import json, sys
data = json.loads(sys.argv[1])
args = sys.argv[2:]
for k, v in zip(args[0::2], args[1::2]):
    data[k] = v
print(json.dumps(data))
' "${OVERRIDES_JSON}" "${kv_pairs[@]}")"
fi

log_info "Rendering configuration from template: ${TEMPLATE_FILE}"
render_conf_preserving_comments "${TEMPLATE_FILE}" "${OUTPUT_FILE}" "${OVERRIDES_JSON}"

log_info "Verifying comment fidelity with template..."
if verify_conf_comment_fidelity "${TEMPLATE_FILE}" "${OUTPUT_FILE}"; then
    log_success "Generated configuration: ${OUTPUT_FILE} (100% comment and structure fidelity confirmed)"
else
    log_fatal "Generated configuration failed comment fidelity check against template!"
fi
