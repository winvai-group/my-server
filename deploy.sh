#!/bin/bash
# ==============================================================================
# linux-hardening-setup: deploy.sh
# Purpose: Remote orchestrator for provisioning servers from an operator workstation.
# ==============================================================================
set -Eeuo pipefail

DEPLOY_ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source foundational modules
# shellcheck source=lib/constants.sh
source "${DEPLOY_ROOT_DIR}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${DEPLOY_ROOT_DIR}/lib/common.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${DEPLOY_ROOT_DIR}/lib/deploy_ssh.sh"
# shellcheck source=lib/deploy_profile.sh
source "${DEPLOY_ROOT_DIR}/lib/deploy_profile.sh"

CONFIG_FILE="${DEPLOY_ROOT_DIR}/config/server.conf"
DRY_RUN=false
RUN_VERIFY_ONLY=false
IS_LOCAL_MODE=false
RESET_HOST_KEYS=false
TARGET_PHASE=""
ROLLBACK_DIR=""
ASKPASS_SCRIPT=""
LOCAL_BUNDLE_DIR=""
BUNDLE_TAR=""
CM_SOCK="/tmp/deploy-cm-$$"
CONNECT_PORT=""
CONNECT_USER=""
IS_REPEAT_RUN=false
REPEAT_DETECTION_REASON=""
RESOLVED_KEY_FILE=""

cleanup() {
    if [[ -n "${LOCAL_BUNDLE_DIR:-}" && -d "${LOCAL_BUNDLE_DIR}" ]]; then
        rm -rf "${LOCAL_BUNDLE_DIR}"
    fi
    if [[ -n "${BUNDLE_TAR:-}" && -f "${BUNDLE_TAR}" ]]; then
        rm -f "${BUNDLE_TAR}"
    fi
    if [[ -n "${ASKPASS_SCRIPT:-}" && -f "${ASKPASS_SCRIPT}" ]]; then
        rm -f "${ASKPASS_SCRIPT}"
    fi
    if [[ -n "${CM_SOCK:-}" && -S "${CM_SOCK}" ]]; then
        ssh -O exit -o "ControlPath=${CM_SOCK}" "${CONNECT_USER:-${INITIAL_USER:-unknown}}@${SERVER_IP:-unknown}" 2> /dev/null || true
        rm -f "${CM_SOCK}" 2> /dev/null || true
    fi
}
trap cleanup EXIT INT TERM

print_usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Provisioning and hardening orchestrator for linux-hardening-setup.

Options:
  --config <path>       Path to server configuration file (default: config/server.conf)
  --local               Execute hardening suite directly on the local machine (bypasses SSH)
  --dry-run             Validate configuration and prerequisites without changing server
  --phase <1-6>         Execute only the specified phase (1 to 6)
  --verify              Run post-hardening compliance verification test suite
  --rollback <dir>      Restore system configuration from a backup directory
  --reset-host-keys     Remove stale known_hosts entries for target host before connecting
  -h, --help            Show this help message and exit

Examples:
  ./deploy.sh --config config/server.conf
  ./deploy.sh --local --config config/server.conf
  ./deploy.sh --dry-run
  ./deploy.sh --verify
  ./deploy.sh --phase 1
  ./deploy.sh --rollback /var/backups/hardening-20261120-120000.123
EOF
}

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --config)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --config requires a valid file path argument."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                CONFIG_FILE="$2"
                shift 2
                ;;
            --local)
                IS_LOCAL_MODE=true
                shift
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --verify)
                RUN_VERIFY_ONLY=true
                shift
                ;;
            --phase)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --phase requires a phase number (1-6)."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                if [[ ! "$2" =~ ^[1-6]$ ]]; then
                    log_error "Invalid phase '$2'. Phase must be an integer between 1 and 6."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                TARGET_PHASE="$2"
                shift 2
                ;;
            --rollback)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --rollback requires a backup directory argument."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                ROLLBACK_DIR="$2"
                shift 2
                ;;
            --reset-host-keys)
                RESET_HOST_KEYS=true
                shift
                ;;
            -h | --help)
                print_usage
                exit "${EXIT_SUCCESS}"
                ;;
            *)
                log_error "Unknown option: $1"
                print_usage
                exit "${EXIT_ERR_ARGS}"
                ;;
        esac
    done

    # Validate mutually exclusive action flags
    local action_count=0
    [[ -n "${TARGET_PHASE}" ]] && action_count=$((action_count + 1))
    [[ "${RUN_VERIFY_ONLY}" == "true" ]] && action_count=$((action_count + 1))
    [[ -n "${ROLLBACK_DIR}" ]] && action_count=$((action_count + 1))
    if ((action_count > 1)); then
        log_error "Options --phase, --verify, and --rollback are mutually exclusive."
        print_usage
        exit "${EXIT_ERR_ARGS}"
    fi
}

validate_prerequisites() {
    log_info "Validating local workstation prerequisites..."
    if ! command -v ssh &> /dev/null; then
        log_fatal "OpenSSH client ('ssh') is not installed locally."
    fi
    if ! command -v scp &> /dev/null; then
        log_fatal "OpenSSH copy tool ('scp') is not installed locally."
    fi
    if ! command -v tar &> /dev/null; then
        log_fatal "Tar archiving utility ('tar') is not installed locally."
    fi
    log_success "Local prerequisites verified."
}

ensure_remote_prerequisites() {
    log_info "Checking remote prerequisites on ${SERVER_IP}..."
    if ! run_remote_ssh "command -v tar >/dev/null 2>&1"; then
        log_warn "Remote host is missing 'tar'. Attempting automated installation..."
        local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
        local tar_ok=false
        if [[ "${active_user}" != "root" ]]; then
            if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
                run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "sudo -S -p '' sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
            else
                run_remote_ssh "sudo sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
            fi
        else
            run_remote_ssh "sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
        fi

        if [[ "${tar_ok}" != "true" ]]; then
            log_fatal "Remote host is missing 'tar' and automated installation failed."
        fi
        log_success "Remote 'tar' utility installed successfully."
    fi
}

execute_local_mode() {
    log_info "Execution mode: LOCAL (executing setup.sh directly on this machine)..."
    local local_args=()
    if [[ -n "${CONFIG_FILE:-}" ]]; then
        local_args+=(--config "${CONFIG_FILE}")
    fi
    if [[ "${DRY_RUN}" == "true" ]]; then
        local_args+=(--dry-run)
    fi
    if [[ "${RUN_VERIFY_ONLY}" == "true" ]]; then
        local_args+=(--verify)
    fi
    if [[ -n "${TARGET_PHASE}" ]]; then
        local_args+=(--phase "${TARGET_PHASE}")
    fi
    if [[ -n "${ROLLBACK_DIR}" ]]; then
        local_args+=(--rollback "${ROLLBACK_DIR}")
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
        exit $?
    fi

    if [[ "$(id -u)" -ne 0 ]]; then
        if ! command -v sudo &> /dev/null; then
            log_fatal "Local execution requires root privileges or 'sudo' utility."
        fi
        log_info "Elevating privileges using sudo for local execution..."
        exec sudo "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
    else
        exec "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
    fi
}

verify_post_hardening_ssh() {
    if [[ "${RUN_VERIFY_ONLY}" == "true" || -n "${ROLLBACK_DIR}" || (-n "${TARGET_PHASE}" && "${TARGET_PHASE}" != "2") ]]; then
        return 0
    fi

    log_info "Verifying post-hardening connection to new SSH port ${TARGET_SSH_PORT} as ${TARGET_ADMIN_USER}..."
    local privkey_file=""
    privkey_file="$(resolve_ssh_key_file)"

    if [[ -f "${privkey_file}" ]]; then
        log_info "Testing SSH authentication using private key: ${privkey_file}..."
        local test_ssh_opts=(
            -p "${TARGET_SSH_PORT}"
            -i "${privkey_file}"
            -o "BatchMode=yes"
            -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        )
        append_ssh_extra_opts test_ssh_opts "${SSH_EXTRA_OPTS:-}"
        if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
            "${TARGET_ADMIN_USER}@${SERVER_IP}" "whoami; hostname" 2> /dev/null; then
            log_success "Post-Hardening Verification PASSED: Successfully connected to port ${TARGET_SSH_PORT} as ${TARGET_ADMIN_USER}!"
        else
            log_warn "Notice: Automated key test could not connect (key might require passphrase or bastion). Please test manually: ssh -p ${TARGET_SSH_PORT} ${TARGET_ADMIN_USER}@${SERVER_IP}"
        fi
    fi
}

sanitize_bundle_config() {
    local conf_path="$1"
    local embed_pubkey="${2:-}"
    local embed_admin_user="${3:-}"

    if ! command -v python3 > /dev/null 2>&1; then
        log_fatal "python3 is required to sanitize deployment bundle config safely."
    fi

    EMBED_PUBKEY="${embed_pubkey}" \
        EMBED_ADMIN_USER="${embed_admin_user}" \
        python3 - "${conf_path}" << 'PYEOF'
import os
import re
import sys

conf_path = sys.argv[1]
embed_pubkey = os.environ.get("EMBED_PUBKEY", "")
embed_admin_user = os.environ.get("EMBED_ADMIN_USER", "")

def dq_escape(val):
    for ch in ("\n", "\r", "\0"):
        if ch in val:
            raise SystemExit("ERROR: Control character forbidden in embedded configuration value.")
    return val.replace("\\", "\\\\").replace('"', '\\"')

strip_keys = {"INITIAL_PASSWORD", "SUDO_PASSWORD"}
key_re = re.compile(r"^(\s*)([A-Z_][A-Z0-9_]*)\s*=.*$")

with open(conf_path, "r", encoding="utf-8") as f:
    lines = f.readlines()

out_lines = []
for raw in lines:
    m = key_re.match(raw)
    if m and m.group(2) in strip_keys:
        out_lines.append(f'{m.group(1)}{m.group(2)}=""\n')
    else:
        out_lines.append(raw)

if embed_pubkey:
    out_lines.append("\n# Auto-embedded by deploy.sh from local operator workstation\n")
    out_lines.append(f'TARGET_ADMIN_SSH_PUBKEY="{dq_escape(embed_pubkey)}"\n')
    out_lines.append('TARGET_ADMIN_SSH_PUBKEY_FILE=""\n')

if embed_admin_user:
    out_lines.append("\n# Auto-embedded by deploy.sh from remote user resolution\n")
    out_lines.append(f'TARGET_ADMIN_USER="{dq_escape(embed_admin_user)}"\n')

tmp_out = f"{conf_path}.tmp"
with open(tmp_out, "w", encoding="utf-8") as f:
    f.writelines(out_lines)
os.chmod(tmp_out, 0o600)
os.replace(tmp_out, conf_path)
PYEOF
}

main() {
    parse_arguments "$@"

    load_config "${CONFIG_FILE}"
    validate_config

    # Support local execution mode (bypasses SSH)
    if [[ "${IS_LOCAL_MODE}" == "true" || "${EXECUTION_MODE:-}" == "local" ]]; then
        execute_local_mode
    fi

    if [[ "${RESET_HOST_KEYS}" == "true" || "${RESET_KNOWN_HOSTS:-false}" == "true" ]]; then
        cleanup_stale_hostkeys
    fi
    validate_prerequisites
    detect_connection_profile
    setup_auth_wrapper
    verify_remote_connectivity
    resolve_remote_admin_account
    resolve_remote_privilege_escalation
    log_connection_profile_summary

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_success "Remote dry run validation completed successfully."
        exit "${EXIT_SUCCESS}"
    fi

    # Ensure remote host has basic tools before bundle transfer
    ensure_remote_prerequisites

    # Create temporary bundle tarball on local machine (registered in EXIT trap)
    log_info "Creating deployment bundle..."
    LOCAL_BUNDLE_DIR="$(mktemp -d /tmp/hardening-build.XXXXXX)"
    chmod "${PERM_BACKUP_DIR}" "${LOCAL_BUNDLE_DIR}"
    local local_bundle_dir="${LOCAL_BUNDLE_DIR}"
    cp -a "${DEPLOY_ROOT_DIR}/." "${local_bundle_dir}/"
    cp -a "${CONFIG_FILE}" "${local_bundle_dir}/config/server.conf"
    chmod "${PERM_SECURE_CONFIG}" "${local_bundle_dir}/config/server.conf"

    # Embed local admin public key (if set via file), resolved TARGET_ADMIN_USER,
    # and strip local SSH/sudo passwords so plaintext secrets never enter the remote tarball.
    local embed_pubkey=""
    if [[ -z "${TARGET_ADMIN_SSH_PUBKEY:-}" && -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE}" ]]; then
        embed_pubkey="$(cat "${TARGET_ADMIN_SSH_PUBKEY_FILE}")"
    fi
    sanitize_bundle_config "${local_bundle_dir}/config/server.conf" "${embed_pubkey}" "${TARGET_ADMIN_USER:-}"

    BUNDLE_TAR="$(mktemp /tmp/hardening-bundle.XXXXXX.tar.gz)"
    chmod "${PERM_SECURE_CONFIG}" "${BUNDLE_TAR}"
    local bundle_tar="${BUNDLE_TAR}"
    tar -czf "${bundle_tar}" \
        --exclude=".git" \
        --exclude="*.log" \
        --exclude="*.swp" \
        -C "${local_bundle_dir}" .
    rm -rf "${local_bundle_dir}"
    LOCAL_BUNDLE_DIR=""

    # Prepare restricted remote directory atomically via mktemp -d (zero predictable /tmp paths)
    local remote_temp_dir
    remote_temp_dir="$(run_remote_ssh "d=\$(mktemp -d /tmp/hardening.XXXXXX) && chmod ${PERM_OWNER_EXEC} \"\${d}\" && printf '%s\n' \"\${d}\"")"
    if [[ ! "${remote_temp_dir}" =~ ^/tmp/hardening\.[A-Za-z0-9]{6,}$ ]]; then
        log_fatal "Unexpected remote staging directory returned by mktemp: '${remote_temp_dir}'"
    fi
    log_info "Created remote staging directory: ${remote_temp_dir}..."

    # Upload bundle
    log_info "Uploading deployment bundle to ${SERVER_IP}..."
    run_remote_scp "${bundle_tar}" "${remote_temp_dir}/bundle.tar.gz"
    rm -f "${bundle_tar}"
    BUNDLE_TAR=""

    # Extract and execute setup.sh on remote server
    log_info "Extracting bundle and executing setup.sh remotely..."
    local setup_args="--config config/server.conf"
    if [[ "${RUN_VERIFY_ONLY}" == "true" ]]; then
        setup_args="--config config/server.conf --verify"
    elif [[ -n "${TARGET_PHASE}" ]]; then
        setup_args="--config config/server.conf --phase ${TARGET_PHASE}"
    elif [[ -n "${ROLLBACK_DIR}" ]]; then
        setup_args="--rollback ${ROLLBACK_DIR}"
    fi

    local exec_cmd="trap 'rm -rf \"${remote_temp_dir}\"' EXIT; cd '${remote_temp_dir}' && tar -xzf bundle.tar.gz && chmod +x setup.sh"
    local use_sudo_stdin=false

    if [[ "${CONNECT_USER}" != "root" || "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" || "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_nopasswd" ]]; then
        if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
            exec_cmd="${exec_cmd} && sudo -S -p '' ./setup.sh ${setup_args}"
            use_sudo_stdin=true
        else
            exec_cmd="${exec_cmd} && sudo ./setup.sh ${setup_args}"
        fi
    else
        exec_cmd="${exec_cmd} && ./setup.sh ${setup_args}"
    fi

    local remote_exec_rc=0
    if [[ "${use_sudo_stdin}" == "true" ]]; then
        run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" || remote_exec_rc=$?
    else
        run_remote_ssh "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" || remote_exec_rc=$?
    fi
    if [[ "${remote_exec_rc}" -ne 0 ]]; then
        log_fatal "Remote setup execution failed on ${SERVER_IP} (remote_exit=${remote_exec_rc})."
    fi

    log_success "Remote setup execution finished."
    verify_post_hardening_ssh
    log_success "Remote deployment and server hardening completed successfully!"
}

main "$@"
