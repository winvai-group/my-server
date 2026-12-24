#!/bin/bash
# ==============================================================================
# .agents/scripts/gatekeeper-main.sh
# Purpose: Strict dual-tier verification gatekeeper protecting the 'main' branch.
#          Main branch updates/merges are BLOCKED until both Ubuntu LTS targets
#          (24.04 & 26.04) pass docker_smoke AND real_host_e2e for active hash.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
TARGET_BRANCH=""
COMMIT_SHA=""
SHOW_SUMMARY_ONLY=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -b, --branch <name>     Target branch to check (default: current branch)
  -c, --commit <sha>      Specific commit SHA to reference (default: HEAD)
  -s, --summary           Display current Ubuntu LTS (2-OS) dual-tier matrix state without blocking
  -h, --help              Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -b | --branch)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            TARGET_BRANCH="$2"
            shift 2
            ;;
        -c | --commit)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            COMMIT_SHA="$2"
            shift 2
            ;;
        -s | --summary)
            SHOW_SUMMARY_ONLY=true
            shift 1
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown argument: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

init_matrix_state_if_missing

if [[ -z "${TARGET_BRANCH}" ]]; then
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
        TARGET_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "unknown")"
    else
        TARGET_BRANCH="unknown"
    fi
fi

if [[ -z "${COMMIT_SHA}" ]]; then
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
        COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "")"
    fi
fi

STATE_FILE="$(get_matrix_state_file)"
if [[ -n "${COMMIT_SHA}" && "${COMMIT_SHA}" != "working-tree" ]]; then
    if ! git -C "${REPO_ROOT}" cat-file -e "${COMMIT_SHA}^{commit}" > /dev/null 2>&1; then
        log_fatal "Cannot resolve commit '${COMMIT_SHA}' for gatekeeper check (fail-closed)."
    fi
    CURRENT_TREE_HASH="$(compute_code_tree_hash "${REPO_ROOT}" "${COMMIT_SHA}")"
else
    CURRENT_TREE_HASH="$(compute_code_tree_hash "${REPO_ROOT}")"
fi

USE_COLOR="0"
if [[ -t 1 && "${TERM:-}" != "dumb" ]]; then
    USE_COLOR="1"
fi

display_summary() {
    echo ""
    echo "================================================================================"
    echo "          UBUNTU LTS (2-OS) DUAL-TIER MATRIX STATUS (DOCKER + VMWARE)           "
    echo "================================================================================"
    python3 - "${STATE_FILE}" "${CURRENT_TREE_HASH}" "${USE_COLOR}" << 'PYEOF'
import json
import sys

state_file, current_tree_hash, use_color_flag = sys.argv[1:4]
use_color = use_color_flag == "1"
with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

print(f"Last State Update : {data.get('last_updated', 'unknown')}")
print(f"Recorded Commit   : {data.get('commit_sha', 'none')}")
hash_prefix_len = 16
print(f"Active Tree Hash  : {current_tree_hash[:hash_prefix_len]}...")
print("")
print(f"{'Target OS':<18} | {'Family':<6} | {'Docker':<8} | {'VMware E2E':<10} | {'Hash Match'}")
print("-" * 80)

def color_status(s):
    if not use_color:
        return f"{s:<8}"
    if s == "PASS":
        return f"\033[0;32m{s:<8}\033[0m"
    if s == "FAIL":
        return f"\033[0;31m{s:<8}\033[0m"
    return f"\033[0;33m{s:<8}\033[0m"

for name, info in data.get("targets", {}).items():
    d_info = info.get("docker_smoke", {})
    r_info = info.get("real_host_e2e", {})
    d_st = d_info.get("status", "PENDING")
    r_st = r_info.get("status", "PENDING")
    d_match = d_info.get("code_tree_hash", "") == current_tree_hash
    r_match = r_info.get("code_tree_hash", "") == current_tree_hash
    match_str = f"D:{'OK' if d_match else 'STALE'} V:{'OK' if r_match else 'STALE'}"
    print(f"{name:<18} | {info.get('family', ''):<6} | {color_status(d_st)} | {color_status(r_st)}   | {match_str}")
print("=" * 80)
PYEOF
    echo ""
}

if [[ "${SHOW_SUMMARY_ONLY}" == true ]]; then
    display_summary
    exit "${EXIT_CODE_SUCCESS}"
fi

if [[ "${TARGET_BRANCH}" != "main" ]]; then
    log_info "Gatekeeper check: Branch '${TARGET_BRANCH}' is not 'main'. Main-gate enforcement bypassed."
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "Evaluating Main Gatekeeper invariant for branch 'main' (Commit: ${COMMIT_SHA:0:8})..."
display_summary

if verify_all_targets_passed "${COMMIT_SHA}"; then
    log_success "MAIN BRANCH GATEWAY CLEARED! Both Ubuntu LTS targets passed Docker + VMware E2E for active code tree."
    exit "${EXIT_CODE_SUCCESS}"
else
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD} [GATEKEEPER REJECTION] MAIN BRANCH UPDATE PROHIBITED!                          ${COLOR_RESET}"
    echo -e "${COLOR_RED} Mandate violation: Both Ubuntu targets (24.04, 26.04) must pass Docker & VMware. ${COLOR_RESET}"
    echo -e "${COLOR_RED} Run: .agents/scripts/run-docker-matrix.sh --record                             ${COLOR_RESET}"
    echo -e "${COLOR_RED} Run: .agents/scripts/run-vmware-matrix.sh                                      ${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    exit "${EXIT_CODE_GATE_BLOCKED}"
fi
