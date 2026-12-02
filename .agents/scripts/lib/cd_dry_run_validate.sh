#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/cd_dry_run_validate.sh
# Purpose: Isolated dry-run validator for server-agnostic CD configuration.
#          Executed as a standalone script so lib/common.sh color constants do
#          not collide with .agents/scripts/lib/common.sh and BASH_SOURCE stays
#          defined under kcov instrumentation.
# ==============================================================================
set -euo pipefail

main() {
    if [[ $# -lt 2 || -z "${1:-}" || -z "${2:-}" ]]; then
        echo "Usage: $0 <repo_root> <conf_file>" >&2
        exit 1
    fi

    local repo_root="$1"
    local conf_file="$2"

    # shellcheck source=lib/constants.sh
    source "${repo_root}/lib/constants.sh"
    # shellcheck source=lib/common.sh
    source "${repo_root}/lib/common.sh"
    # shellcheck source=lib/deploy_ssh.sh
    source "${repo_root}/lib/deploy_ssh.sh"
    # shellcheck source=lib/deploy_profile.sh
    source "${repo_root}/lib/deploy_profile.sh"
    # shellcheck source=/dev/null
    source "${conf_file}"

    validate_config

    if [[ -z "${SERVER_IP:-}" ]]; then
        log_fatal "SERVER_IP cannot be empty for remote CD deployment."
    fi

    if [[ "${EXECUTION_MODE:-remote}" != "local" ]]; then
        local bin
        for bin in ssh scp tar; do
            if ! command -v "${bin}" > /dev/null 2>&1; then
                log_warn "Local deployment tool '${bin}' is not installed (required for live remote CD execution)."
            fi
        done
    fi

    local repeat_candidates=()
    mapfile -t repeat_candidates < <(build_candidate_admin_users)
    local repeat_users_str
    repeat_users_str="$(
        IFS=,
        echo "${repeat_candidates[*]}"
    )"
    local resolved_key
    resolved_key="$(resolve_ssh_key_file)"
    if [[ -z "${resolved_key}" ]]; then
        resolved_key="${INITIAL_SSH_KEY_PATH:-${TARGET_ADMIN_SSH_PUBKEY_FILE%.pub}}"
    fi

    log_info "[DRY-RUN] CD Target Host       : ${SERVER_IP}"
    log_info "[DRY-RUN] Initial Connect User : ${INITIAL_USER:-root} (port ${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}, auth ${INITIAL_AUTH_METHOD:-password}, sudo ${INITIAL_PRIVILEGE_ESCALATION:-sudo_password})"
    log_info "[DRY-RUN] Target Admin User    : ${TARGET_ADMIN_USER}"
    log_info "[DRY-RUN] Hardened SSH Port    : ${TARGET_SSH_PORT}"
    log_info "[DRY-RUN] Repeat-Run Fallback  : port ${TARGET_SSH_PORT}, candidates [${repeat_users_str}], auth key (${resolved_key:-auto}), ALLOW_PASSWORDLESS_SUDO=${ALLOW_PASSWORDLESS_SUDO:-false}"
    log_info "[DRY-RUN] Web Primary Domain   : ${PRIMARY_DOMAIN}"
}

main "$@"
