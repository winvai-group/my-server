#!/bin/bash
# ==============================================================================
# .agents/scripts/run-os-matrix.sh
# Purpose: Orchestrate and record test executions across the 2 mandatory
#          Ubuntu LTS OS targets (docker_smoke and real_host_e2e tiers).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
TARGET_OS=""
PROFILE_ID=""
RECORD_STATUS=""
RECORD_DETAILS=""
VERIFICATION_TIER="real"
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -t, --target <os_id>      Specific OS target to test or record (or 'all')
  -p, --profile <id>        Profile ID for schema v2 manual FAIL/PENDING record
  -r, --record <status>     Record test status manually: FAIL or PENDING (PASS forbidden; runner-only)
      --tier <docker|real>  Verification tier to record (default: real)
  -d, --details <text>      Optional test notes or execution summary
  -n, --dry-run             Perform dry-run without updating remote hosts
  -l, --list                List all 2 required Ubuntu OS targets
  -h, --help                Show this help message

Supported OS Targets (2):
  Ubuntu LTS: ubuntu-24.04, ubuntu-26.04
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t | --target)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            TARGET_OS="$2"
            shift 2
            ;;
        -p | --profile)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            PROFILE_ID="$2"
            shift 2
            ;;
        -r | --record)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            RECORD_STATUS="$2"
            shift 2
            ;;
        --tier)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            VERIFICATION_TIER="$2"
            shift 2
            ;;
        -d | --details)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            RECORD_DETAILS="$2"
            shift 2
            ;;
        -n | --dry-run)
            DRY_RUN=true
            shift 1
            ;;
        -l | --list)
            echo "Required OS Targets (2):"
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

CURRENT_COMMIT="working-tree"
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    CURRENT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "working-tree")"
fi

if [[ -n "${TARGET_OS}" && -n "${RECORD_STATUS}" ]]; then
    if [[ "${RECORD_STATUS}" == "PASS" ]]; then
        log_fatal "Manual '--record PASS' is FORBIDDEN (P0-1 fail-closed integrity invariant). PASS attestations must be produced exclusively by verified runners (run-docker-matrix.sh / run-vmware-matrix.sh / CI workflow attestation)."
    fi
    if [[ -z "${PROFILE_ID}" ]]; then
        log_fatal "Schema v2 requires '--profile <id>' when recording status '${RECORD_STATUS}'."
    fi
    if [[ "${TARGET_OS}" == "all" ]]; then
        for t in "${REQUIRED_OS_TARGETS[@]}"; do
            log_info "Recording [${VERIFICATION_TIER}] profile '${PROFILE_ID}' status '${RECORD_STATUS}' for target: ${t}"
            update_os_profile_status "${t}" "${PROFILE_ID}" "${RECORD_STATUS}" "${CURRENT_COMMIT}" "${RECORD_DETAILS}" "${VERIFICATION_TIER}" "manual" "false" "false"
        done
        log_success "Updated all 2 Ubuntu OS targets [${VERIFICATION_TIER}:${PROFILE_ID}] to status: ${RECORD_STATUS}"
    else
        log_info "Recording [${VERIFICATION_TIER}] profile '${PROFILE_ID}' status '${RECORD_STATUS}' for target: ${TARGET_OS}"
        update_os_profile_status "${TARGET_OS}" "${PROFILE_ID}" "${RECORD_STATUS}" "${CURRENT_COMMIT}" "${RECORD_DETAILS}" "${VERIFICATION_TIER}" "manual" "false" "false"
        log_success "Updated target ${TARGET_OS} [${VERIFICATION_TIER}:${PROFILE_ID}] to status: ${RECORD_STATUS}"
    fi
    exit "${EXIT_CODE_SUCCESS}"
fi

if [[ -z "${TARGET_OS}" ]]; then
    log_warn "No target specified. Displaying current matrix summary:"
    "${SCRIPT_DIR}/gatekeeper-main.sh" --summary
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "Target selected: ${TARGET_OS}"
if [[ "${DRY_RUN}" == true ]]; then
    log_info "Executing local dry-run validation for ${TARGET_OS}..."
    "${REPO_ROOT}/setup.sh" --config "${REPO_ROOT}/config/server.conf.example" --dry-run
    log_success "Local dry-run completed successfully for ${TARGET_OS}."
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "For automated VMware sequential testing on clean clones, run:"
echo "  .agents/scripts/run-vmware-matrix.sh --target ${TARGET_OS}"
log_info "Or for manual remote host verification (note: manual '--record PASS' is forbidden per P0-1):"
echo "  .agents/scripts/generate-test-conf.sh --output config/test-${TARGET_OS}.conf --set SERVER_IP=<IP> ..."
echo "  ./deploy.sh --config config/test-${TARGET_OS}.conf"
echo "  ./deploy.sh --config config/test-${TARGET_OS}.conf --verify"
echo "  # PASS attestations must be recorded by run-vmware-matrix.sh or verified CI runner."
