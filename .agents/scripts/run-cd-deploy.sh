#!/bin/bash
# ==============================================================================
# .agents/scripts/run-cd-deploy.sh
# Purpose: Server-agnostic Continuous Delivery (CD) orchestrator using any
#          standard *.conf file (VPS, bare-metal, cloud VM, or local VM).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"

CD_CONF_FILE="${CD_CONFIG:-}"
VERIFY_ONLY=false
RESET_HOST_KEYS=false
SKIP_GATEKEEPER=false
BREAK_GLASS_CONFIRM=""
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Server-agnostic Continuous Delivery (CD) deployment orchestrator.
Deploys verified hardening releases to any target server (VPS, bare-metal,
cloud VM, or local VM) described by a standard *.conf configuration file.

Options:
  -c, --config <path>     Path to target CD server *.conf file
                          (required, or set CD_CONFIG env var)
      --verify-only       Run ./deploy.sh --config <path> --verify only
      --reset-host-keys   Pass --reset-host-keys through to deploy.sh
      --skip-gatekeeper   Break-glass override (requires --break-glass-confirm I-ACCEPT-UNVERIFIED-CD)
      --break-glass-confirm <phrase>  Explicit confirmation phrase for break-glass override
  -n, --dry-run           Validate config, check gatekeeper status, and preview
                          the deploy.sh command without modifying the target server
  -h, --help              Show this help message

Examples:
  $0 --config config/cd-prod.conf
  $0 --config config/cd-prod.conf --dry-run
  $0 --config config/cd-prod.conf --verify-only
  CD_CONFIG=config/cd-prod.conf $0 --reset-host-keys
EOF
    exit "${exit_code}"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c | --config)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Missing or invalid value for $1. Pass a *.conf file path or set CD_CONFIG."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                CD_CONF_FILE="$2"
                shift 2
                ;;
            --verify-only)
                VERIFY_ONLY=true
                shift 1
                ;;
            --reset-host-keys)
                RESET_HOST_KEYS=true
                shift 1
                ;;
            --skip-gatekeeper)
                SKIP_GATEKEEPER=true
                shift 1
                ;;
            --break-glass-confirm)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    log_error "Missing confirmation phrase for --break-glass-confirm."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                BREAK_GLASS_CONFIRM="$2"
                shift 2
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
}

validate_cd_config_file() {
    if [[ -z "${CD_CONF_FILE}" ]]; then
        log_error "Target CD configuration file is required. Use --config <path> or set CD_CONFIG."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi

    if [[ ! -f "${CD_CONF_FILE}" ]]; then
        log_fatal "CD configuration file not found: '${CD_CONF_FILE}'."
    fi

    local conf_dir conf_base abs_conf abs_example
    conf_dir="$(cd "$(dirname "${CD_CONF_FILE}")" && pwd)"
    conf_base="$(basename "${CD_CONF_FILE}")"
    abs_conf="${conf_dir}/${conf_base}"
    abs_example="${REPO_ROOT}/config/server.conf.example"

    if [[ "${DRY_RUN}" == false && "${abs_conf}" == "${abs_example}" ]]; then
        log_fatal "Refusing to use template '${CD_CONF_FILE}' as a live CD target. Copy config/server.conf.example to a dedicated git-ignored '*.conf' file (e.g., config/cd-prod.conf)."
    fi

    local perms
    perms="$(stat -c '%a' "${CD_CONF_FILE}" 2> /dev/null || echo "")"
    if [[ -n "${perms}" && "${perms}" != "${PERM_SECURE_CONFIG}" ]]; then
        log_warn "CD config '${CD_CONF_FILE}' has permissions '${perms}' (recommended: chmod ${PERM_SECURE_CONFIG})."
    fi
}

check_gatekeeper_status() {
    if [[ "${SKIP_GATEKEEPER}" == true ]]; then
        if [[ "${BREAK_GLASS_CONFIRM}" != "I-ACCEPT-UNVERIFIED-CD" ]]; then
            log_fatal "--skip-gatekeeper is locked down (P1-3). Pass --break-glass-confirm I-ACCEPT-UNVERIFIED-CD only for documented emergency break-glass deployments."
        fi
        local audit_log="${REPO_ROOT}/.agents/knowledge/break-glass-audit.log"
        local audit_ts
        audit_ts="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
        printf '%s | run-cd-deploy.sh | --skip-gatekeeper | config=%s | user=%s\n' \
            "${audit_ts}" "${CD_CONF_FILE}" "${USER:-unknown}" >> "${audit_log}"
        log_warn "BREAK-GLASS: Main Branch Gatekeeper skipped (--skip-gatekeeper confirmed); recorded in ${audit_log}."
        return 0
    fi

    if [[ "${DRY_RUN}" == true ]]; then
        log_info "[DRY-RUN] Checking Main Branch Gatekeeper status..."
        if "${SCRIPT_DIR}/gatekeeper-main.sh" --branch main > /dev/null 2>&1; then
            log_success "[DRY-RUN] Main Branch Gatekeeper status: PASS"
        else
            log_warn "[DRY-RUN] Main Branch Gatekeeper status: BLOCKED (live CD deploy without --skip-gatekeeper will be rejected)."
        fi
        return 0
    fi

    log_info "Verifying Main Branch Gatekeeper before CD deployment..."
    if ! "${SCRIPT_DIR}/gatekeeper-main.sh" --branch main; then
        log_error "CD deployment blocked: Main Branch Gatekeeper did not pass for active code_tree_hash."
        log_error "Complete Docker + VMware verification first, or pass --skip-gatekeeper to override."
        exit "${EXIT_CODE_GATE_BLOCKED}"
    fi
}

validate_cd_config_dry_run() {
    local target_conf="$1"
    local abs_dir abs_base abs_target_conf
    abs_dir="$(cd "$(dirname "${target_conf}")" && pwd)"
    abs_base="$(basename "${target_conf}")"
    abs_target_conf="${abs_dir}/${abs_base}"

    "${SCRIPT_DIR}/lib/cd_dry_run_validate.sh" "${REPO_ROOT}" "${abs_target_conf}"
}

main() {
    parse_args "$@"
    validate_cd_config_file
    check_gatekeeper_status

    local deploy_args=(--config "${CD_CONF_FILE}")
    if [[ "${VERIFY_ONLY}" == true ]]; then
        deploy_args+=(--verify)
    fi
    if [[ "${RESET_HOST_KEYS}" == true ]]; then
        deploy_args+=(--reset-host-keys)
    fi

    if [[ "${DRY_RUN}" == true ]]; then
        log_info "[DRY-RUN] Validating remote CD configuration '${CD_CONF_FILE}'..."
        validate_cd_config_dry_run "${CD_CONF_FILE}"
        echo "[DRY-RUN] Would execute: ${REPO_ROOT}/deploy.sh ${deploy_args[*]}"
        log_success "[DRY-RUN] Generic CD validation and preview completed."
        exit "${EXIT_CODE_SUCCESS}"
    fi

    log_info "Starting server-agnostic CD deployment using '${CD_CONF_FILE}'..."
    "${REPO_ROOT}/deploy.sh" "${deploy_args[@]}"

    log_success "CD deployment completed successfully for '${CD_CONF_FILE}'!"
}

main "$@"
