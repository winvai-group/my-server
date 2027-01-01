#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/deploy_profile.sh
# Purpose: Automatic repeat-run detection, candidate admin user probing,
#          remote connectivity verification, and sudo escalation resolution.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_LINUX_HARDENING_DEPLOY_PROFILE_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_DEPLOY_PROFILE_LOADED=1

_DEPLOY_PROFILE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${_DEPLOY_PROFILE_LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${_DEPLOY_PROFILE_LIB_DIR}/common.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${_DEPLOY_PROFILE_LIB_DIR}/deploy_ssh.sh"

build_candidate_admin_users() {
    local candidates=()
    local user=""
    local seen=" "

    for user in "${SSH_USER:-}" "${INITIAL_USER:-}" "${TARGET_ADMIN_USER:-}"; do
        if [[ -z "${user}" ]]; then
            continue
        fi
        # Skip 'root' when building admin candidates unless explicitly provided via SSH_USER
        if [[ "${user}" == "root" && "${user}" != "${SSH_USER:-}" ]]; then
            continue
        fi
        if [[ "${seen}" != *" ${user} "* ]]; then
            candidates+=("${user}")
            seen+="${user} "
        fi
    done

    if [[ "${#candidates[@]}" -eq 0 && -n "${TARGET_ADMIN_USER:-}" ]]; then
        candidates+=("${TARGET_ADMIN_USER}")
    fi

    printf '%s\n' "${candidates[@]}"
}

select_repeat_run_admin_user() {
    local target_port="$1"
    local key_file="$2"
    local candidates=()
    local candidate=""

    mapfile -t candidates < <(build_candidate_admin_users)
    for candidate in "${candidates[@]}"; do
        [[ -z "${candidate}" ]] && continue
        if probe_ssh_key_auth "${SERVER_IP}" "${target_port}" "${candidate}" "${key_file}"; then
            echo "${candidate}"
            return 0
        fi
    done

    return 1
}

detect_connection_profile() {
    local initial_port="${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}"
    if [[ -n "${SSH_PORT:-}" && "${SSH_PORT}" != "${PORT_SSH_DEFAULT}" ]]; then
        initial_port="${SSH_PORT}"
    elif [[ -n "${SSH_PORT:-}" && -z "${INITIAL_SSH_PORT:-}" ]]; then
        initial_port="${SSH_PORT}"
    fi

    CONNECT_PORT="${initial_port}"
    CONNECT_USER="${SSH_USER:-${INITIAL_USER:-root}}"
    IS_REPEAT_RUN=false
    REPEAT_DETECTION_REASON=""
    RESOLVED_KEY_FILE="$(resolve_ssh_key_file)"

    if ((CONNECT_PORT == TARGET_SSH_PORT)); then
        IS_REPEAT_RUN=true
        REPEAT_DETECTION_REASON="configured SSH port (${CONNECT_PORT}) matches TARGET_SSH_PORT"
    else
        local initial_open=false
        local target_open=false
        if probe_tcp_port "${SERVER_IP}" "${CONNECT_PORT}"; then
            initial_open=true
        fi
        if probe_tcp_port "${SERVER_IP}" "${TARGET_SSH_PORT}"; then
            target_open=true
        fi

        if [[ "${initial_open}" == "false" && "${target_open}" == "true" ]]; then
            IS_REPEAT_RUN=true
            REPEAT_DETECTION_REASON="initial port ${CONNECT_PORT} is closed and hardened port ${TARGET_SSH_PORT} is open"
        elif [[ "${target_open}" == "true" ]]; then
            local matched_user=""
            if matched_user="$(select_repeat_run_admin_user "${TARGET_SSH_PORT}" "${RESOLVED_KEY_FILE}")"; then
                IS_REPEAT_RUN=true
                CONNECT_USER="${matched_user}"
                REPEAT_DETECTION_REASON="hardened port ${TARGET_SSH_PORT} accepts key auth for '${matched_user}'"
            fi
        fi
    fi

    if [[ "${IS_REPEAT_RUN}" == "true" ]]; then
        CONNECT_PORT="${TARGET_SSH_PORT}"
        INITIAL_AUTH_METHOD="key"
        RESOLVED_KEY_FILE="$(resolve_ssh_key_file)"

        if [[ -z "${REPEAT_DETECTION_REASON}" || "${REPEAT_DETECTION_REASON}" != *"accepts key auth"* ]]; then
            local probed_user=""
            if probed_user="$(select_repeat_run_admin_user "${CONNECT_PORT}" "${RESOLVED_KEY_FILE}")"; then
                CONNECT_USER="${probed_user}"
            else
                local fallback_candidates=()
                mapfile -t fallback_candidates < <(build_candidate_admin_users)
                if [[ "${#fallback_candidates[@]}" -gt 0 && -n "${fallback_candidates[0]}" ]]; then
                    CONNECT_USER="${fallback_candidates[0]}"
                fi
            fi
        fi

        log_info "Detected REPEAT EXECUTION mode (${REPEAT_DETECTION_REASON})."
        log_info "Auto-configured repeat profile: user='${CONNECT_USER}', port=${CONNECT_PORT}, auth='${INITIAL_AUTH_METHOD}', key='${RESOLVED_KEY_FILE:-ssh-agent/default}'."
    else
        log_info "Detected INITIAL PROVISIONING mode: user='${CONNECT_USER}', port=${CONNECT_PORT}, auth='${INITIAL_AUTH_METHOD}'."
    fi
}

verify_remote_connectivity() {
    log_info "Testing remote connectivity to ${CONNECT_USER}@${SERVER_IP}:${CONNECT_PORT}..."
    if run_remote_ssh "uname -srm" > /dev/null 2>&1; then
        log_success "Connection test successful."
        return 0
    fi

    local auto_switched=false

    # Test target admin user via key auth on current port if initial root connection failed
    if [[ "${CONNECT_USER}" == "root" && -n "${TARGET_ADMIN_USER:-}" ]]; then
        log_warn "Connection as root to port ${CONNECT_PORT} failed. Testing '${TARGET_ADMIN_USER}' via key auth on port ${CONNECT_PORT}..."
        local orig_user="${CONNECT_USER}"
        local prev_user_auth="${INITIAL_AUTH_METHOD}"
        reset_control_socket "${orig_user}"
        CONNECT_USER="${TARGET_ADMIN_USER}"
        INITIAL_AUTH_METHOD="key"
        if run_remote_ssh "uname -srm" > /dev/null 2>&1; then
            IS_REPEAT_RUN=true
            auto_switched=true
            log_success "Successfully connected to port ${CONNECT_PORT} as '${CONNECT_USER}'!"
        else
            CONNECT_USER="${orig_user}"
            INITIAL_AUTH_METHOD="${prev_user_auth}"
        fi
    fi

    # Fallback: probe TARGET_SSH_PORT with candidate admin users via SSH key auth (with brief retry)
    if [[ "${auto_switched}" != "true" ]]; then
        log_warn "Connection to port ${CONNECT_PORT} failed. Probing hardened port ${TARGET_SSH_PORT} with SSH key auth..."
        local orig_port="${CONNECT_PORT}"
        local orig_user="${CONNECT_USER}"
        local prev_port_auth="${INITIAL_AUTH_METHOD}"
        reset_control_socket "${orig_user}"

        local key_file
        key_file="$(resolve_ssh_key_file)"
        local matched_user=""
        if matched_user="$(select_repeat_run_admin_user "${TARGET_SSH_PORT}" "${key_file}")"; then
            CONNECT_PORT="${TARGET_SSH_PORT}"
            CONNECT_USER="${matched_user}"
            INITIAL_AUTH_METHOD="key"
            IS_REPEAT_RUN=true
            auto_switched=true
        else
            sleep "${SSH_RETRY_DELAY_SEC}"
            if matched_user="$(select_repeat_run_admin_user "${TARGET_SSH_PORT}" "${key_file}")"; then
                CONNECT_PORT="${TARGET_SSH_PORT}"
                CONNECT_USER="${matched_user}"
                INITIAL_AUTH_METHOD="key"
                IS_REPEAT_RUN=true
                auto_switched=true
            else
                CONNECT_PORT="${orig_port}"
                CONNECT_USER="${orig_user}"
                INITIAL_AUTH_METHOD="${prev_port_auth}"
            fi
        fi

        if [[ "${auto_switched}" == "true" ]]; then
            log_success "Fallback succeeded: connected to hardened port ${CONNECT_PORT} as '${CONNECT_USER}' (repeat-execution mode)."
        fi
    fi

    if [[ "${auto_switched}" != "true" ]]; then
        log_fatal "Unable to connect to target server ${SERVER_IP} on port ${CONNECT_PORT} (or hardened port ${TARGET_SSH_PORT}). Verify SERVER_IP, SSH credentials/key, and firewall reachability."
    fi

    log_success "Connection test successful."
}

resolve_remote_admin_account() {
    if [[ "${CONNECT_USER}" != "root" ]]; then
        TARGET_ADMIN_USER="${CONNECT_USER}"
        log_info "Retaining existing user '${TARGET_ADMIN_USER}' as TARGET_ADMIN_USER."
        return 0
    fi

    local remote_users=()
    mapfile -t remote_users < <(run_remote_ssh "awk -F: -v min_uid='${UID_MIN_NON_ROOT}' -v nobody_uid='${UID_NOBODY}' '(\$3 >= min_uid && \$3 != nobody_uid) {print \$1}' /etc/passwd" 2> /dev/null || true)
    if [[ "${#remote_users[@]}" -eq 0 || -z "${remote_users[0]:-}" ]]; then
        TARGET_ADMIN_USER="${DEFAULT_ADMIN_USER}"
        log_info "Single root user detected. TARGET_ADMIN_USER set to: ${TARGET_ADMIN_USER}"
        return 0
    fi

    local allow_fallback="${ALLOW_ADMIN_USER_FALLBACK:-${DEFAULT_ALLOW_ADMIN_USER_FALLBACK}}"
    if [[ -n "${INITIAL_USER:-}" && "${INITIAL_USER}" != "root" ]] && _user_in_list "${INITIAL_USER}" "${remote_users[@]}"; then
        TARGET_ADMIN_USER="${INITIAL_USER}"
        log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as TARGET_ADMIN_USER."
    elif [[ -n "${TARGET_ADMIN_USER:-}" && "${TARGET_ADMIN_USER}" != "root" ]] && _user_in_list "${TARGET_ADMIN_USER}" "${remote_users[@]}"; then
        log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as TARGET_ADMIN_USER."
    elif [[ "${allow_fallback}" == "true" ]]; then
        TARGET_ADMIN_USER="${remote_users[0]}"
        log_warn "ALLOW_ADMIN_USER_FALLBACK=true: falling back to first existing non-root user '${TARGET_ADMIN_USER}' (found: ${remote_users[*]})."
    else
        log_fatal_code "${EXIT_ERR_CONFIG}" "Ambiguous remote non-root account(s) (${remote_users[*]}): neither INITIAL_USER ('${INITIAL_USER:-}') nor TARGET_ADMIN_USER ('${TARGET_ADMIN_USER:-}') matches an existing user. Set TARGET_ADMIN_USER/INITIAL_USER explicitly, or set ALLOW_ADMIN_USER_FALLBACK='true' to allow legacy fallback."
    fi
    if [[ "${CONNECT_USER}" != "${TARGET_ADMIN_USER}" ]]; then
        log_warn "Connected SSH user '${CONNECT_USER}' differs from resolved TARGET_ADMIN_USER '${TARGET_ADMIN_USER}'."
    fi
}

resolve_remote_privilege_escalation() {
    if [[ "${CONNECT_USER}" == "root" ]]; then
        INITIAL_PRIVILEGE_ESCALATION="none"
        return 0
    fi

    log_info "Verifying remote privilege escalation for user '${CONNECT_USER}'..."
    if run_remote_ssh "sudo -n true" 2> /dev/null; then
        INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
        log_success "Remote privilege escalation verified: passwordless sudo active (sudo_nopasswd)."
        return 0
    fi

    INITIAL_PRIVILEGE_ESCALATION="sudo_password"
    local sudo_pass="${SUDO_PASSWORD:-${INITIAL_PASSWORD:-}}"
    if [[ -z "${sudo_pass}" ]]; then
        if [[ -t 0 ]]; then
            echo -n "Enter sudo password for ${CONNECT_USER}@${SERVER_IP}: "
            read -r -s sudo_pass || true
            echo ""
        else
            # Non-TTY: allow piped secret on stdin (e.g. automated tests), fail cleanly on EOF/empty
            if ! read -r -s sudo_pass; then
                sudo_pass=""
            fi
        fi
    fi

    if [[ -z "${sudo_pass}" ]] || ! run_remote_ssh_with_stdin "${sudo_pass}" "sudo -S -p '' true" 2> /dev/null; then
        log_fatal "Remote privilege escalation check failed: invalid or missing sudo password for '${CONNECT_USER}' on ${SERVER_IP}."
    fi

    SUDO_PASSWORD="${sudo_pass}"
    log_success "Remote privilege escalation verified: sudo with password (sudo_password)."
}

log_connection_profile_summary() {
    local mode_label="initial provisioning"
    if [[ "${IS_REPEAT_RUN:-false}" == "true" ]]; then
        mode_label="repeat execution"
    fi
    log_info "Active Connection Profile [${mode_label}]: user=${CONNECT_USER}, port=${CONNECT_PORT}, auth=${INITIAL_AUTH_METHOD}, sudo=${INITIAL_PRIVILEGE_ESCALATION}"
}
