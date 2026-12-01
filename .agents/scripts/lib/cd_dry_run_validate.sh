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

    log_info "[DRY-RUN] CD Target Host       : ${SERVER_IP}"
    log_info "[DRY-RUN] Initial Connect User : ${INITIAL_USER:-root} (port ${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}})"
    log_info "[DRY-RUN] Target Admin User    : ${TARGET_ADMIN_USER}"
    log_info "[DRY-RUN] Hardened SSH Port    : ${TARGET_SSH_PORT}"
    log_info "[DRY-RUN] Web Primary Domain   : ${PRIMARY_DOMAIN}"
}

main "$@"
