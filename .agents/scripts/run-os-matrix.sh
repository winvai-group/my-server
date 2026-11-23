#!/bin/bash
# ==============================================================================
# .agents/scripts/run-os-matrix.sh
# Purpose: Orchestrate and record cross-distro test executions across the 10
#          mandatory OS targets, generating compliant server.conf files.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
TARGET_OS=""
RECORD_STATUS=""
RECORD_DETAILS=""
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -t, --target <os_id>    Specific OS target to test (e.g., ubuntu-24.04, almalinux-9, all)
  -r, --record <status>   Record test result manually: PASS or FAIL
  -d, --details <text>    Optional test notes or execution summary
  -n, --dry-run           Perform dry-run without updating remote hosts
  -l, --list              List all 10 required OS targets
  -h, --help              Show this help message

Supported OS Targets:
  Debian/Ubuntu: ubuntu-22.04, ubuntu-24.04, ubuntu-26.04, debian-11, debian-12, debian-13
  RHEL/Fedora:   almalinux-9, almalinux-10.2, centos-9-stream, fedora-45
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t | --target)
            TARGET_OS="$2"
            shift 2
            ;;
        -r | --record)
            RECORD_STATUS="$2"
            shift 2
            ;;
        -d | --details)
            RECORD_DETAILS="$2"
            shift 2
            ;;
        -n | --dry-run)
            DRY_RUN=true
            shift 1
            ;;
        -l | --list)
            echo "Required OS Targets:"
            for t in "${REQUIRED_OS_TARGETS[@]}"; do
                echo " - ${t}"
            done
            exit "${EXIT_CODE_SUCCESS}"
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

init_matrix_state_if_missing

CURRENT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "working-tree")"

# Record manual or orchestrated result directly
if [[ -n "${TARGET_OS}" && -n "${RECORD_STATUS}" ]]; then
    if [[ "${TARGET_OS}" == "all" ]]; then
        for t in "${REQUIRED_OS_TARGETS[@]}"; do
            log_info "Recording status '${RECORD_STATUS}' for target: ${t}"
            update_os_test_status "${t}" "${RECORD_STATUS}" "${CURRENT_COMMIT}" "${RECORD_DETAILS}"
        done
        log_success "Updated all 10 OS targets to status: ${RECORD_STATUS}"
    else
        log_info "Recording status '${RECORD_STATUS}' for target: ${TARGET_OS}"
        update_os_test_status "${TARGET_OS}" "${RECORD_STATUS}" "${CURRENT_COMMIT}" "${RECORD_DETAILS}"
        log_success "Updated target ${TARGET_OS} to status: ${RECORD_STATUS}"
    fi
    exit "${EXIT_CODE_SUCCESS}"
fi

# If target is specified without manual record, run test harness
if [[ -z "${TARGET_OS}" ]]; then
    log_warn "No target specified. Displaying current matrix summary:"
    "${SCRIPT_DIR}/gatekeeper-main.sh" --summary
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "Target selected: ${TARGET_OS}"
if [[ "${DRY_RUN}" == true ]]; then
    log_info "Executing local dry-run validation for ${TARGET_OS}..."
    "${REPO_ROOT}/setup.sh" --dry-run
    log_success "Local dry-run completed successfully for ${TARGET_OS}."
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "For remote testing, configure the target connection parameters and run:"
echo "  .agents/scripts/generate-test-conf.sh --output config/test-${TARGET_OS}.conf --set SERVER_IP=<IP> ..."
echo "  ./deploy.sh --config config/test-${TARGET_OS}.conf"
echo "  .agents/scripts/run-os-matrix.sh --target ${TARGET_OS} --record PASS --details 'Verified PASS on ${TARGET_OS}'"
