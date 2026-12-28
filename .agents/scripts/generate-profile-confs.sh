#!/bin/bash
# ==============================================================================
# .agents/scripts/generate-profile-confs.sh
# Purpose: Export local git-ignored config/profiles/u2404-*.conf and
#          u2604-*.conf files (mode 0600, 100% comment fidelity) from
#          .agents/knowledge/matrix-profiles.json + config/vmware-lab.conf.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"

CONF_FILE="${REPO_ROOT}/config/vmware-lab.conf"
OUTPUT_DIR="${REPO_ROOT}/config/profiles"
PROFILES_MANIFEST="$(get_matrix_profiles_file)"
TARGET_CHOICE="all"
PROFILE_CHOICE="all"
FORCE=false
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Export git-ignored local profile configs (mode 0600, 100% comment fidelity)
for selective manual testing (e.g., ./deploy.sh --config config/profiles/u2404-vpn-nftables.conf).

Options:
  -c, --config <path>             Path to VMware lab config (default: config/vmware-lab.conf)
  -o, --output-dir <dir>          Output directory (default: config/profiles)
  -t, --target <os_id|all>        ubuntu-24.04, ubuntu-26.04, or all (default: all)
  -p, --profiles <all|id1,id2>    Profiles to export (default: all)
      --profiles-manifest <path>  Path to matrix-profiles.json
      --force                     Overwrite existing local *.conf files
  -n, --dry-run                   Preview files and non-secret override keys without writing
  -h, --help                      Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c | --config)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            CONF_FILE="$2"
            shift 2
            ;;
        -o | --output-dir)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -t | --target)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            TARGET_CHOICE="$2"
            shift 2
            ;;
        -p | --profiles)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILE_CHOICE="$2"
            shift 2
            ;;
        --profiles-manifest)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILES_MANIFEST="$2"
            shift 2
            ;;
        --force)
            FORCE=true
            shift 1
            ;;
        -n | --dry-run)
            DRY_RUN=true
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

os_prefix() {
    case "$1" in
        ubuntu-24.04) echo "u2404" ;;
        ubuntu-26.04) echo "u2604" ;;
        *) log_fatal "Unsupported OS target '${1}'." ;;
    esac
}

validate_matrix_profiles_manifest "${PROFILES_MANIFEST}" || log_fatal "Invalid matrix profiles manifest: '${PROFILES_MANIFEST}'."

SELECTED_PROFILES=()
mapfile -t SELECTED_PROFILES < <(resolve_matrix_profiles "${PROFILES_MANIFEST}" "${PROFILE_CHOICE}")

if [[ ! -f "${CONF_FILE}" ]]; then
    if [[ "${DRY_RUN}" == true && -f "${REPO_ROOT}/config/vmware-lab.conf.example" ]]; then
        log_warn "Local '${CONF_FILE}' not found; using config/vmware-lab.conf.example for --dry-run preview."
        CONF_FILE="${REPO_ROOT}/config/vmware-lab.conf.example"
    else
        log_fatal "Missing VMware lab config '${CONF_FILE}'. Copy config/vmware-lab.conf.example and populate locally."
    fi
fi

# shellcheck source=config/vmware-lab.conf.example
source "${CONF_FILE}"

VMWARE_TARGET_ADMIN_USER="${VMWARE_TARGET_ADMIN_USER:-secadmin}"
VMWARE_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT:-${PORT_SSH_DEFAULT}}"
VMWARE_TARGET_ADMIN_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE:-~/.ssh/id_ed25519.pub}"
VMWARE_PRIMARY_DOMAIN_SUFFIX="${VMWARE_PRIMARY_DOMAIN_SUFFIX:-lab.example.invalid}"

if [[ "${#VMWARE_TEST_TARGETS[@]}" -eq 0 ]]; then
    log_fatal "VMWARE_TEST_TARGETS array is empty in '${CONF_FILE}'."
fi

SELECTED_TARGETS=()
for entry in "${VMWARE_TEST_TARGETS[@]}"; do
    os_id="${entry%%|*}"
    if [[ "${TARGET_CHOICE}" == "all" || "${TARGET_CHOICE}" == "${os_id}" ]]; then
        SELECTED_TARGETS+=("${entry}")
    fi
done
if [[ "${#SELECTED_TARGETS[@]}" -eq 0 ]]; then
    log_error "No target matched '${TARGET_CHOICE}'."
    usage "${EXIT_CODE_INVALID_ARGS}"
fi

# Validate output dir resolves cleanly (reject empty / root path)
ABS_OUT_DIR="$(
    python3 - "${OUTPUT_DIR}" << 'PYEOF'
import os
import sys
print(os.path.abspath(sys.argv[1]))
PYEOF
)"
if [[ "${ABS_OUT_DIR}" == "/" ]]; then
    log_fatal "Refusing to export profiles into '/'."
fi

if [[ "${DRY_RUN}" == false ]]; then
    mkdir -p "${ABS_OUT_DIR}"
    chmod 700 "${ABS_OUT_DIR}"
fi

generated=0
skipped=0

for entry in "${SELECTED_TARGETS[@]}"; do
    IFS='|' read -r os_id _template_name clone_name init_user init_pass host_ip nat_ip priv_esc <<< "${entry}"
    prefix="$(os_prefix "${os_id}")"
    active_ip="${nat_ip:-${host_ip}}"

    for profile_id in "${SELECTED_PROFILES[@]}"; do
        out_file="${ABS_OUT_DIR}/${prefix}-${profile_id}.conf"
        overrides_json="$(get_matrix_profile_overrides_json "${PROFILES_MANIFEST}" "${profile_id}")"

        if [[ "${DRY_RUN}" == true ]]; then
            keys_list="$(
                python3 - "${overrides_json}" << 'PYEOF'
import json
import sys
print(", ".join(sorted(json.loads(sys.argv[1]).keys())))
PYEOF
            )"
            echo "[DRY-RUN] Would generate '${out_file}' (mode 0600, os=${os_id}, profile=${profile_id}, override_keys=[${keys_list}], force=${FORCE})"
            generated=$((generated + 1))
            continue
        fi

        if [[ -e "${out_file}" && "${FORCE}" == false ]]; then
            log_warn "Skipping existing file '${out_file}' (pass --force to overwrite)."
            skipped=$((skipped + 1))
            continue
        fi

        # Precedence: server.conf.example -> manifest behavioral overrides -> runtime lab connection keys
        PROFILE_OVERRIDES_JSON="${overrides_json}" \
            VM_CONF_SERVER_IP="${active_ip}" \
            VM_CONF_INITIAL_USER="${init_user}" \
            VM_CONF_INITIAL_SSH_PORT="${PORT_SSH_DEFAULT}" \
            VM_CONF_SUDO_PASSWORD="${init_pass}" \
            VM_CONF_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT}" \
            VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
            VM_CONF_TARGET_HOSTNAME="${clone_name}" \
            VM_CONF_PRIMARY_DOMAIN="${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
            VM_CONF_INITIAL_AUTH_METHOD="password" \
            VM_CONF_INITIAL_PRIV_ESC="${priv_esc}" \
            VM_CONF_INITIAL_PASSWORD="${init_pass}" \
            VM_CONF_TARGET_ADMIN_USER="${VMWARE_TARGET_ADMIN_USER}" \
            python3 - << 'PYEOF' | "${SCRIPT_DIR}/generate-test-conf.sh" --output "${out_file}" --json-stdin
import json
import os

d = json.loads(os.environ["PROFILE_OVERRIDES_JSON"])
runtime = {
    "SERVER_IP": os.environ["VM_CONF_SERVER_IP"],
    "INITIAL_USER": os.environ["VM_CONF_INITIAL_USER"],
    "INITIAL_SSH_PORT": os.environ["VM_CONF_INITIAL_SSH_PORT"],
    "SUDO_PASSWORD": os.environ["VM_CONF_SUDO_PASSWORD"],
    "TARGET_SSH_PORT": os.environ["VM_CONF_TARGET_SSH_PORT"],
    "TARGET_ADMIN_SSH_PUBKEY_FILE": os.environ["VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE"],
    "TARGET_HOSTNAME": os.environ["VM_CONF_TARGET_HOSTNAME"],
    "PRIMARY_DOMAIN": os.environ["VM_CONF_PRIMARY_DOMAIN"],
    "INITIAL_AUTH_METHOD": os.environ["VM_CONF_INITIAL_AUTH_METHOD"],
    "INITIAL_PRIVILEGE_ESCALATION": os.environ["VM_CONF_INITIAL_PRIV_ESC"],
    "INITIAL_PASSWORD": os.environ["VM_CONF_INITIAL_PASSWORD"],
    "TARGET_ADMIN_USER": os.environ["VM_CONF_TARGET_ADMIN_USER"],
}
d.update(runtime)
print(json.dumps(d))
PYEOF
        chmod 600 "${out_file}"
        generated=$((generated + 1))
    done
done

log_success "Profile export complete: generated=${generated}, skipped=${skipped}, output_dir='${ABS_OUT_DIR}'."
