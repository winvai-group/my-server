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

CONFIG_FILE="${DEPLOY_ROOT_DIR}/config/server.conf"
DRY_RUN=false
RUN_VERIFY_ONLY=false
IS_LOCAL_MODE=false
RESET_HOST_KEYS=false
TARGET_PHASE=""
ROLLBACK_DIR=""
ASKPASS_SCRIPT=""
CM_SOCK="/tmp/deploy-cm-$$"
CONNECT_PORT=""
CONNECT_USER=""

cleanup() {
    if [[ -n "${ASKPASS_SCRIPT:-}" && -f "${ASKPASS_SCRIPT}" ]]; then
        rm -f "${ASKPASS_SCRIPT}"
    fi
    if [[ -n "${CM_SOCK:-}" && -S "${CM_SOCK}" ]]; then
        ssh -O exit -o "ControlPath=${CM_SOCK}" "${CONNECT_USER:-${INITIAL_USER:-unknown}}@${SERVER_IP:-unknown}" 2> /dev/null || true
        rm -f "${CM_SOCK}" 2> /dev/null || true
    fi
}
trap cleanup EXIT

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

cleanup_stale_hostkeys() {
    if [[ -f "${HOME}/.ssh/known_hosts" && -n "${SERVER_IP:-}" ]]; then
        ssh-keygen -R "${SERVER_IP}" > /dev/null 2>&1 || true
        if [[ -n "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${TARGET_SSH_PORT}" > /dev/null 2>&1 || true
        fi
        if [[ -n "${CONNECT_PORT:-}" && "${CONNECT_PORT}" != "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${CONNECT_PORT}" > /dev/null 2>&1 || true
        fi
        if [[ -n "${INITIAL_SSH_PORT:-}" && "${INITIAL_SSH_PORT}" != "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${INITIAL_SSH_PORT}" > /dev/null 2>&1 || true
        fi
    fi
}

setup_auth_wrapper() {
    # If password authentication is used, prepare SSH_ASKPASS without embedding secret in file
    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]]; then
        local active_user="${CONNECT_USER:-${INITIAL_USER}}"
        if [[ -z "${INITIAL_PASSWORD:-}" ]]; then
            echo -n "Enter initial SSH password for ${active_user}@${SERVER_IP}: "
            read -r -s INITIAL_PASSWORD
            echo ""
        fi

        if [[ -z "${SUDO_PASSWORD:-}" ]]; then
            SUDO_PASSWORD="${INITIAL_PASSWORD}"
        fi

        local old_umask
        old_umask="$(umask)"
        umask 077
        ASKPASS_SCRIPT="$(mktemp /tmp/deploy-askpass.XXXXXX)"
        cat << 'EOF' > "${ASKPASS_SCRIPT}"
#!/bin/sh
printf '%s\n' "${DEPLOY_ASKPASS_SECRET:-}"
EOF
        chmod "${PERM_OWNER_EXEC}" "${ASKPASS_SCRIPT}"
        umask "${old_umask}"
    fi
}

probe_tcp_port() {
    local host="$1"
    local port="$2"

    if command -v nc &> /dev/null; then
        timeout "${SLEEP_STEP_SEC}s" nc -z -w "${SLEEP_STEP_SEC}" "${host}" "${port}" 2> /dev/null
        return $?
    fi
    # shellcheck disable=SC2016 # Child bash expands $1/$2 positional args safely
    timeout "${SLEEP_STEP_SEC}s" bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3<&-' _ "${host}" "${port}" 2> /dev/null
}

resolve_ssh_key_file() {
    local key_file="${INITIAL_SSH_KEY_PATH:-}"
    if [[ -z "${key_file}" || ! -f "${key_file}" ]]; then
        if [[ -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE%.pub}" ]]; then
            key_file="${TARGET_ADMIN_SSH_PUBKEY_FILE%.pub}"
        elif [[ -f "${HOME}/.ssh/id_ed25519" ]]; then
            key_file="${HOME}/.ssh/id_ed25519"
        fi
    fi
    if [[ -n "${key_file}" && -f "${key_file}" ]]; then
        echo "${key_file}"
    fi
}

run_remote_ssh() {
    local cmd="$1"
    local timeout_val="${2:-${SSH_COMMAND_TIMEOUT_SEC}}"
    local active_port="${CONNECT_PORT:-${SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
    local ssh_opts=(
        -p "${active_port}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ServerAliveInterval=30"
        -o "ServerAliveCountMax=20"
        -o "ControlMaster=auto"
        -o "ControlPath=${CM_SOCK}"
        -o "ControlPersist=300s"
    )

    if [[ -n "${SSH_EXTRA_OPTS:-}" ]]; then
        # shellcheck disable=SC2206
        ssh_opts+=(${SSH_EXTRA_OPTS})
    else
        ssh_opts+=(-o "StrictHostKeyChecking=accept-new")
    fi

    local key_file
    key_file="$(resolve_ssh_key_file)"
    if [[ -n "${key_file}" ]]; then
        ssh_opts+=(-i "${key_file}")
    fi

    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && command -v sshpass &> /dev/null; then
        timeout "${timeout_val}s" env SSHPASS="${INITIAL_PASSWORD}" sshpass -e ssh "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
    elif [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && [[ -n "${ASKPASS_SCRIPT:-}" ]]; then
        timeout "${timeout_val}s" env DISPLAY="dummy:0" SSH_ASKPASS="${ASKPASS_SCRIPT}" SSH_ASKPASS_REQUIRE="force" DEPLOY_ASKPASS_SECRET="${INITIAL_PASSWORD}" ssh "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
    else
        timeout "${timeout_val}s" ssh -o "BatchMode=yes" "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
    fi
}

run_remote_ssh_with_stdin() {
    local stdin_data="$1"
    local cmd="$2"
    local timeout_val="${3:-${SSH_COMMAND_TIMEOUT_SEC}}"

    printf '%s\n' "${stdin_data}" | run_remote_ssh "${cmd}" "${timeout_val}"
}

run_remote_scp() {
    local src="$1"
    local dst="$2"
    local timeout_val="${3:-${DEPLOY_UPLOAD_TIMEOUT_SEC}}"
    local active_port="${CONNECT_PORT:-${SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
    local scp_opts=(
        -P "${active_port}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ServerAliveInterval=30"
        -o "ServerAliveCountMax=20"
        -o "ControlPath=${CM_SOCK}"
    )

    if [[ -n "${SSH_EXTRA_OPTS:-}" ]]; then
        # shellcheck disable=SC2206
        scp_opts+=(${SSH_EXTRA_OPTS})
    else
        scp_opts+=(-o "StrictHostKeyChecking=accept-new")
    fi

    local key_file
    key_file="$(resolve_ssh_key_file)"
    if [[ -n "${key_file}" ]]; then
        scp_opts+=(-i "${key_file}")
    fi

    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && command -v sshpass &> /dev/null; then
        timeout "${timeout_val}s" env SSHPASS="${INITIAL_PASSWORD}" sshpass -e scp "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
    elif [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && [[ -n "${ASKPASS_SCRIPT:-}" ]]; then
        timeout "${timeout_val}s" env DISPLAY="dummy:0" SSH_ASKPASS="${ASKPASS_SCRIPT}" SSH_ASKPASS_REQUIRE="force" DEPLOY_ASKPASS_SECRET="${INITIAL_PASSWORD}" scp "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
    else
        timeout "${timeout_val}s" scp -o "BatchMode=yes" "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
    fi
}

main() {
    parse_arguments "$@"

    load_config "${CONFIG_FILE}"
    validate_config

    # Support local execution mode (bypasses SSH)
    if [[ "${IS_LOCAL_MODE}" == "true" || "${EXECUTION_MODE:-}" == "local" ]]; then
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
    fi

    CONNECT_PORT="${SSH_PORT:-${CONNECT_SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    CONNECT_USER="${SSH_USER:-${INITIAL_USER}}"

    if [[ "${RESET_HOST_KEYS}" == "true" || "${RESET_KNOWN_HOSTS:-false}" == "true" ]]; then
        cleanup_stale_hostkeys
    fi
    validate_prerequisites
    setup_auth_wrapper

    # Fast port probe to immediately detect hardened port and avoid connection timeouts
    if ((CONNECT_PORT != TARGET_SSH_PORT)); then
        if ! probe_tcp_port "${SERVER_IP}" "${CONNECT_PORT}"; then
            if probe_tcp_port "${SERVER_IP}" "${TARGET_SSH_PORT}"; then
                log_info "Initial port ${CONNECT_PORT} closed, hardened port ${TARGET_SSH_PORT} active. Auto-adjusting to ${TARGET_SSH_PORT}..."
                CONNECT_PORT="${TARGET_SSH_PORT}"
                if [[ "${CONNECT_USER}" == "root" && -n "${TARGET_ADMIN_USER:-}" ]]; then
                    CONNECT_USER="${TARGET_ADMIN_USER}"
                    INITIAL_AUTH_METHOD="ssh_key"
                fi
            fi
        fi
    fi

    log_info "Testing remote connectivity to ${CONNECT_USER}@${SERVER_IP}:${CONNECT_PORT}..."
    if ! run_remote_ssh "uname -srm" > /dev/null 2>&1; then
        local auto_switched=false

        # Test target admin user on current port if root connection failed
        if [[ "${CONNECT_USER}" == "root" && -n "${TARGET_ADMIN_USER:-}" ]]; then
            log_warn "Connection as root to port ${CONNECT_PORT} failed. Testing '${TARGET_ADMIN_USER}' on port ${CONNECT_PORT}..."
            local orig_user="${CONNECT_USER}"
            if [[ -S "${CM_SOCK}" ]]; then
                ssh -O exit -o "ControlPath=${CM_SOCK}" "${orig_user}@${SERVER_IP}" 2> /dev/null || true
                rm -f "${CM_SOCK}" 2> /dev/null || true
            fi
            CONNECT_USER="${TARGET_ADMIN_USER}"
            local prev_user_auth="${INITIAL_AUTH_METHOD}"
            INITIAL_AUTH_METHOD="ssh_key"
            if run_remote_ssh "uname -srm" > /dev/null 2>&1; then
                log_success "Successfully connected to port ${CONNECT_PORT} as '${CONNECT_USER}'!"
                log_info "Auto-adjusted active connection user to '${CONNECT_USER}'."
                auto_switched=true
            else
                CONNECT_USER="${orig_user}"
                INITIAL_AUTH_METHOD="${prev_user_auth}"
            fi
        fi

        # If connection on current CONNECT_PORT failed, and target port is different, test if target port is responding
        if [[ "${auto_switched}" != "true" ]] && ((CONNECT_PORT != TARGET_SSH_PORT)); then
            log_warn "Connection to port ${CONNECT_PORT} failed. Testing hardened port ${TARGET_SSH_PORT}..."
            local orig_port="${CONNECT_PORT}"
            local orig_user="${CONNECT_USER}"
            if [[ -S "${CM_SOCK}" ]]; then
                ssh -O exit -o "ControlPath=${CM_SOCK}" "${orig_user}@${SERVER_IP}" 2> /dev/null || true
                rm -f "${CM_SOCK}" 2> /dev/null || true
            fi
            CONNECT_PORT="${TARGET_SSH_PORT}"

            # If user was root, but TARGET_ADMIN_USER is defined, test TARGET_ADMIN_USER
            local prev_port_auth="${INITIAL_AUTH_METHOD}"
            if [[ "${CONNECT_USER}" == "root" && -n "${TARGET_ADMIN_USER:-}" ]]; then
                CONNECT_USER="${TARGET_ADMIN_USER}"
                INITIAL_AUTH_METHOD="ssh_key"
            fi

            if run_remote_ssh "uname -srm" > /dev/null 2>&1 || { sleep 2 && run_remote_ssh "uname -srm" > /dev/null 2>&1; }; then
                log_success "Successfully connected to hardened SSH port ${TARGET_SSH_PORT} as '${CONNECT_USER}'!"
                log_info "Auto-adjusted active connection to port ${CONNECT_PORT} and user '${CONNECT_USER}'."
                auto_switched=true
            else
                CONNECT_PORT="${orig_port}"
                CONNECT_USER="${orig_user}"
                INITIAL_AUTH_METHOD="${prev_port_auth}"
            fi
        fi

        if [[ "${auto_switched}" != "true" ]]; then
            log_fatal "Unable to connect to target server ${SERVER_IP} on port ${CONNECT_PORT}. For repeated runs on an already hardened server, set 'SSH_PORT=${TARGET_SSH_PORT}' and 'SSH_USER=${TARGET_ADMIN_USER:-user}' in your .conf file."
        fi
    fi
    log_success "Connection test successful."

    # Resolve target administrator account on remote server
    if [[ "${CONNECT_USER}" != "root" ]]; then
        TARGET_ADMIN_USER="${CONNECT_USER}"
        log_info "Retaining existing user '${TARGET_ADMIN_USER}' as TARGET_ADMIN_USER."
    else
        local remote_non_root
        remote_non_root="$(run_remote_ssh "awk -F: '(\$3 >= 1000 && \$3 != 65534) {print \$1}' /etc/passwd" 2> /dev/null | head -n1)"
        if [[ -n "${remote_non_root}" ]]; then
            TARGET_ADMIN_USER="${remote_non_root}"
            log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as TARGET_ADMIN_USER."
        else
            TARGET_ADMIN_USER="${DEFAULT_ADMIN_USER}"
            log_info "Single root user detected. TARGET_ADMIN_USER set to: ${TARGET_ADMIN_USER}"
        fi
    fi

    # Validate privilege escalation capability early before staging or deployment
    if [[ "${CONNECT_USER}" != "root" ]]; then
        log_info "Verifying remote privilege escalation for user '${CONNECT_USER}'..."
        if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "none" || "${INITIAL_PRIVILEGE_ESCALATION}" == "su" ]]; then
            if run_remote_ssh "sudo -n true" 2> /dev/null; then
                log_info "Notice: Switched to non-root user '${CONNECT_USER}' with passwordless sudo active. Adjusting INITIAL_PRIVILEGE_ESCALATION to 'sudo_nopasswd'."
                INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
            else
                log_info "Notice: Switched to non-root user '${CONNECT_USER}' requiring sudo authentication. Adjusting INITIAL_PRIVILEGE_ESCALATION to 'sudo_password'."
                INITIAL_PRIVILEGE_ESCALATION="sudo_password"
            fi
        fi
        if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_nopasswd" ]]; then
            if ! run_remote_ssh "sudo -n true" 2> /dev/null; then
                local sudo_pass="${SUDO_PASSWORD:-${INITIAL_PASSWORD:-}}"
                if [[ -n "${sudo_pass}" ]] && run_remote_ssh_with_stdin "${sudo_pass}" "sudo -S -p '' true" 2> /dev/null; then
                    log_warn "Notice: Passwordless sudo failed, but sudo with password succeeded. Automatically adjusting INITIAL_PRIVILEGE_ESCALATION to 'sudo_password'."
                    INITIAL_PRIVILEGE_ESCALATION="sudo_password"
                    SUDO_PASSWORD="${sudo_pass}"
                else
                    log_fatal "Remote user '${CONNECT_USER}' requires a password for sudo, but INITIAL_PRIVILEGE_ESCALATION is set to 'sudo_nopasswd' and valid sudo credentials were not provided."
                fi
            fi
        elif [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
            local sudo_pass="${SUDO_PASSWORD:-${INITIAL_PASSWORD:-}}"
            if [[ -z "${sudo_pass}" ]]; then
                if run_remote_ssh "sudo -n true" 2> /dev/null; then
                    log_info "Notice: User '${CONNECT_USER}' has passwordless sudo active. Adjusting INITIAL_PRIVILEGE_ESCALATION to 'sudo_nopasswd'."
                    INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
                else
                    echo -n "Enter sudo password for ${CONNECT_USER}@${SERVER_IP}: "
                    read -r -s sudo_pass
                    echo ""
                    SUDO_PASSWORD="${sudo_pass}"
                fi
            fi
            if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
                if ! run_remote_ssh_with_stdin "${sudo_pass}" "sudo -S -p '' true" 2> /dev/null; then
                    if run_remote_ssh "sudo -n true" 2> /dev/null; then
                        log_info "Notice: User '${CONNECT_USER}' has passwordless sudo active. Adjusting INITIAL_PRIVILEGE_ESCALATION to 'sudo_nopasswd'."
                        INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
                    else
                        log_fatal "Remote privilege escalation check failed: invalid sudo password for '${CONNECT_USER}' on ${SERVER_IP}."
                    fi
                fi
                SUDO_PASSWORD="${sudo_pass}"
            fi
        fi
        log_success "Remote privilege escalation verified."
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_success "Remote dry run validation completed successfully."
        exit "${EXIT_SUCCESS}"
    fi

    # Ensure remote host has basic tools before bundle transfer
    ensure_remote_prerequisites

    # Create temporary bundle tarball on local machine
    log_info "Creating deployment bundle..."
    local local_bundle_dir
    local_bundle_dir="$(mktemp -d /tmp/hardening-build.XXXXXX)"
    cp -a "${DEPLOY_ROOT_DIR}/." "${local_bundle_dir}/"
    cp -a "${CONFIG_FILE}" "${local_bundle_dir}/config/server.conf"

    # Embed local admin public key if set via file so remote machine has the exact key
    if [[ -z "${TARGET_ADMIN_SSH_PUBKEY:-}" && -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE}" ]]; then
        local pubkey_content
        pubkey_content="$(cat "${TARGET_ADMIN_SSH_PUBKEY_FILE}")"
        {
            echo ""
            echo "# Auto-embedded by deploy.sh from local operator workstation"
            printf 'TARGET_ADMIN_SSH_PUBKEY="%s"\n' "${pubkey_content}"
            echo 'TARGET_ADMIN_SSH_PUBKEY_FILE=""'
        } >> "${local_bundle_dir}/config/server.conf"
    fi

    # Embed resolved TARGET_ADMIN_USER so remote setup.sh operates with exact verified account
    if [[ -n "${TARGET_ADMIN_USER:-}" ]]; then
        {
            echo ""
            echo "# Auto-embedded by deploy.sh from remote user resolution"
            printf 'TARGET_ADMIN_USER="%s"\n' "${TARGET_ADMIN_USER}"
        } >> "${local_bundle_dir}/config/server.conf"
    fi

    local bundle_tar
    bundle_tar="$(mktemp /tmp/hardening-bundle.XXXXXX.tar.gz)"
    tar -czf "${bundle_tar}" \
        --exclude=".git" \
        --exclude="*.log" \
        --exclude="*.swp" \
        -C "${local_bundle_dir}" .
    rm -rf "${local_bundle_dir}"

    # Prepare restricted remote directory
    local remote_temp_dir
    remote_temp_dir="/tmp/hardening-$(date +%s%3N)"
    log_info "Creating remote staging directory: ${remote_temp_dir}..."
    run_remote_ssh "mkdir -p '${remote_temp_dir}' && chmod ${PERM_OWNER_EXEC} '${remote_temp_dir}'"

    # Upload bundle
    log_info "Uploading deployment bundle to ${SERVER_IP}..."
    run_remote_scp "${bundle_tar}" "${remote_temp_dir}/bundle.tar.gz"
    rm -f "${bundle_tar}"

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

    if [[ "${CONNECT_USER}" != "root" ]]; then
        if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
            exec_cmd="${exec_cmd} && sudo -S -p '' ./setup.sh ${setup_args}"
            use_sudo_stdin=true
        else
            exec_cmd="${exec_cmd} && sudo ./setup.sh ${setup_args}"
        fi
    elif [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
        exec_cmd="${exec_cmd} && sudo -S -p '' ./setup.sh ${setup_args}"
        use_sudo_stdin=true
    elif [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_nopasswd" ]]; then
        exec_cmd="${exec_cmd} && sudo ./setup.sh ${setup_args}"
    else
        exec_cmd="${exec_cmd} && ./setup.sh ${setup_args}"
    fi

    local remote_exec_ok=false
    if [[ "${use_sudo_stdin}" == "true" ]]; then
        run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" && remote_exec_ok=true
    else
        run_remote_ssh "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" && remote_exec_ok=true
    fi
    if [[ "${remote_exec_ok}" != "true" ]]; then
        log_fatal "Remote setup execution failed on ${SERVER_IP}."
    fi

    log_success "Remote setup execution finished."

    # Verify post-hardening connection to TARGET_SSH_PORT
    if [[ "${RUN_VERIFY_ONLY}" != "true" && -z "${ROLLBACK_DIR}" && (-z "${TARGET_PHASE}" || "${TARGET_PHASE}" == "2") ]]; then
        log_info "Verifying post-hardening connection to new SSH port ${TARGET_SSH_PORT} as ${TARGET_ADMIN_USER}..."
        local pubkey_file="${TARGET_ADMIN_SSH_PUBKEY_FILE:-${HOME}/.ssh/id_ed25519.pub}"
        local privkey_file="${pubkey_file%.pub}"
        if [[ ! -f "${privkey_file}" && -n "${INITIAL_SSH_KEY_PATH:-}" && -f "${INITIAL_SSH_KEY_PATH}" ]]; then
            privkey_file="${INITIAL_SSH_KEY_PATH}"
        fi

        if [[ -f "${privkey_file}" ]]; then
            log_info "Testing SSH authentication using private key: ${privkey_file}..."
            local test_ssh_opts=(
                -p "${TARGET_SSH_PORT}"
                -i "${privkey_file}"
                -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
            )
            if [[ -n "${SSH_EXTRA_OPTS:-}" ]]; then
                # shellcheck disable=SC2206
                test_ssh_opts+=(${SSH_EXTRA_OPTS})
            else
                test_ssh_opts+=(-o "StrictHostKeyChecking=accept-new")
            fi
            if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
                "${TARGET_ADMIN_USER}@${SERVER_IP}" "whoami; hostname" 2> /dev/null; then
                log_success "Post-Hardening Verification PASSED: Successfully connected to port ${TARGET_SSH_PORT} as ${TARGET_ADMIN_USER}!"
            else
                log_warn "Notice: Automated key test could not connect (key might require passphrase or bastion). Please test manually: ssh -p ${TARGET_SSH_PORT} ${TARGET_ADMIN_USER}@${SERVER_IP}"
            fi
        fi
    fi

    log_success "Remote deployment and server hardening completed successfully!"
}

main "$@"
