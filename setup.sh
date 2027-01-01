#!/bin/bash
# ==============================================================================
# linux-hardening-setup: setup.sh
# Purpose: Master orchestrator for local server hardening and CIS compliance.
# ==============================================================================
set -Eeuo pipefail

HARDENING_ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source foundational modules
# shellcheck source=lib/constants.sh
source "${HARDENING_ROOT_DIR}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${HARDENING_ROOT_DIR}/lib/common.sh"
# shellcheck source=lib/detect_os.sh
source "${HARDENING_ROOT_DIR}/lib/detect_os.sh"
# shellcheck source=lib/phase1_iam.sh
source "${HARDENING_ROOT_DIR}/lib/phase1_iam.sh"
# shellcheck source=lib/phase2_ssh.sh
source "${HARDENING_ROOT_DIR}/lib/phase2_ssh.sh"
# shellcheck source=lib/phase3_perimeter.sh
source "${HARDENING_ROOT_DIR}/lib/phase3_perimeter.sh"
# shellcheck source=lib/phase4_kernel.sh
source "${HARDENING_ROOT_DIR}/lib/phase4_kernel.sh"
# shellcheck source=lib/phase5_doh_nginx.sh
source "${HARDENING_ROOT_DIR}/lib/phase5_doh_nginx.sh"
# shellcheck source=lib/phase6_audit.sh
source "${HARDENING_ROOT_DIR}/lib/phase6_audit.sh"
# shellcheck source=lib/verify.sh
source "${HARDENING_ROOT_DIR}/lib/verify.sh"

CONFIG_FILE="${HARDENING_ROOT_DIR}/config/server.conf"
DRY_RUN=false
RUN_VERIFY_ONLY=false
ROLLBACK_DIR=""
TARGET_PHASE=0

print_usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Production-Grade Linux Hardening & Provisioning Automation Suite.

Options:
  --config <path>       Path to server configuration file (default: config/server.conf)
  --dry-run             Validate configuration and display actions without changing system
  --rollback <dir>      Restore system configuration from a specific backup directory
  --verify              Run post-hardening compliance verification test suite only
  --phase <1-6>         Execute only the specified phase (1 to 6)
  -h, --help            Show this help message and exit

Examples:
  sudo ./setup.sh --config config/server.conf
  sudo ./setup.sh --dry-run
  sudo ./setup.sh --rollback /var/backups/hardening-20261120-120000.123
  sudo ./setup.sh --verify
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
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --rollback)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --rollback requires a backup directory argument."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                if ! validate_rollback_dir_path "$2"; then
                    log_error "Invalid --rollback path '$2'. Must be an absolute path without '..' traversal or shell metacharacters."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                ROLLBACK_DIR="$2"
                shift 2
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
    ((TARGET_PHASE != 0)) && action_count=$((action_count + 1))
    [[ "${RUN_VERIFY_ONLY}" == "true" ]] && action_count=$((action_count + 1))
    [[ -n "${ROLLBACK_DIR}" ]] && action_count=$((action_count + 1))
    if ((action_count > 1)); then
        log_error "Options --phase, --verify, and --rollback are mutually exclusive."
        print_usage
        exit "${EXIT_ERR_ARGS}"
    fi
}

check_root_privilege() {
    if ((EUID != 0)); then
        log_fatal "Root privilege required. Please execute this script with sudo or as root."
    fi
}

main() {
    parse_arguments "$@"

    # 1. Handle rollback without requiring full config load if requested
    if [[ -n "${ROLLBACK_DIR}" ]]; then
        check_root_privilege
        restore_backup "${ROLLBACK_DIR}"
        exit "${EXIT_SUCCESS}"
    fi

    # 2. Load and validate configuration BEFORE dynamic user resolution
    #    so empty/root/invalid TARGET_ADMIN_USER cannot be silently masked.
    load_config "${CONFIG_FILE}"
    validate_config
    if [[ "${DRY_RUN}" == "true" ]]; then
        if ! (resolve_target_admin_user "/etc/passwd") > /dev/null 2>&1; then
            log_warn "Dry-run: keeping configured TARGET_ADMIN_USER='${TARGET_ADMIN_USER}' (local /etc/passwd does not uniquely match INITIAL_USER/TARGET_ADMIN_USER)."
        else
            resolve_target_admin_user "/etc/passwd"
        fi
    else
        resolve_target_admin_user "/etc/passwd"
    fi

    # 3. Detect operating system
    detect_operating_system

    # 4. Handle verify-only execution
    if [[ "${RUN_VERIFY_ONLY}" == "true" ]]; then
        run_verification_suite
        exit $?
    fi

    # 5. Handle Dry-Run Mode
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "================================================================="
        log_info "                       DRY RUN SIMULATION                        "
        log_info "================================================================="
        log_info "Configuration File     : ${CONFIG_FILE}"
        log_info "Target OS Detected     : ${OS_ID} (${OS_FAMILY})"
        log_info "Administrator User     : ${TARGET_ADMIN_USER}"
        log_info "Hardened SSH Port      : ${TARGET_SSH_PORT}"
        log_info "Hostname to Configure  : ${TARGET_HOSTNAME}"
        log_info "Web Primary Domain     : ${PRIMARY_DOMAIN}"
        log_info "DoH Upstream Servers   : ${DOH_UPSTREAM_SERVERS}"
        log_info "Backup Repository      : ${RESTIC_REPOSITORY}"
        if ((TARGET_PHASE == 0)); then
            log_info "Execution Plan         : Phases 1 through 6 will be executed."
        else
            log_info "Execution Plan         : Phase ${TARGET_PHASE} will be executed."
        fi
        log_success "Dry run validation completed. No system changes were applied."
        exit "${EXIT_SUCCESS}"
    fi

    # 6. Privilege check for active execution
    check_root_privilege

    log_info "Starting production server hardening suite on $(hostname)..."
    init_backup_directory

    # 7. Execute Phases
    if ((TARGET_PHASE == 0 || TARGET_PHASE == 1)); then
        run_phase1_iam
    fi

    if ((TARGET_PHASE == 0 || TARGET_PHASE == 2)); then
        run_phase2_ssh
    fi

    if ((TARGET_PHASE == 0 || TARGET_PHASE == 3)); then
        run_phase3_perimeter
    fi

    if ((TARGET_PHASE == 0 || TARGET_PHASE == 4)); then
        run_phase4_kernel
    fi

    if ((TARGET_PHASE == 0 || TARGET_PHASE == 5)); then
        run_phase5_doh_nginx
    fi

    if ((TARGET_PHASE == 0 || TARGET_PHASE == 6)); then
        run_phase6_audit
    fi

    # 8. Run Automated Verification Suite (if full execution)
    if ((TARGET_PHASE == 0)); then
        log_info "Running post-hardening compliance verification..."
        run_verification_suite
        log_success "Linux Hardening & Setup completed successfully!"
    else
        log_success "Phase ${TARGET_PHASE} execution completed successfully!"
    fi

    log_info "Backup manifest recorded in: ${BACKUP_RUN_DIR}/manifest.log"
}

main "$@"
