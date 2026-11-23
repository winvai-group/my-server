#!/bin/bash
# ==============================================================================
# .agents/scripts/gatekeeper-main.sh
# Purpose: Strict verification gatekeeper protecting the 'main' branch.
#          Main branch updates/merges are BLOCKED until all 10 required OS
#          test targets pass on the current commit.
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
  -c, --commit <sha>      Specific commit SHA to verify (default: HEAD)
  -s, --summary           Display current OS test matrix state without blocking
  -h, --help              Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -b | --branch)
            TARGET_BRANCH="$2"
            shift 2
            ;;
        -c | --commit)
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
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
        TARGET_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "unknown")"
    else
        TARGET_BRANCH="unknown"
    fi
fi

if [[ -z "${COMMIT_SHA}" ]]; then
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
        COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "")"
    fi
fi

state_file="$(get_matrix_state_file)"

display_summary() {
    echo ""
    echo "================================================================================"
    echo "                   CROSS-DISTRO OS TEST MATRIX STATUS                           "
    echo "================================================================================"
    python3 -c "
import json, sys
state_file = sys.argv[1]
with open(state_file, 'r', encoding='utf-8') as f:
    data = json.load(f)

print(f'Last State Update: {data.get(\"last_updated\", \"unknown\")}')
print(f'Verified Commit  : {data.get(\"commit_sha\", \"none\")}')
print('')
print(f'{\"Target OS\":<20} | {\"Family\":<8} | {\"Status\":<8} | {\"Tested\":<7} | {\"Notes\"}')
print('-' * 80)
targets = data.get('targets', {})
for name, info in targets.items():
    status = info.get('status', 'PENDING')
    color = '\033[0;32m' if status == 'PASS' else ('\033[0;31m' if status == 'FAIL' else '\033[0;33m')
    rst = '\033[0m'
    tested = 'YES' if info.get('tested', False) else 'NO'
    notes = info.get('notes', '')
    print(f'{name:<20} | {info.get(\"family\", \"\"):<8} | {color}{status:<8}{rst} | {tested:<7} | {notes}')
print('=' * 80)
" "${state_file}"
    echo ""
}

if [[ "${SHOW_SUMMARY_ONLY}" == true ]]; then
    display_summary
    exit "${EXIT_CODE_SUCCESS}"
fi

# Only gatekeeper blocks if branch is 'main' or explicitly targeted
if [[ "${TARGET_BRANCH}" != "main" ]]; then
    log_info "Gatekeeper check: Branch '${TARGET_BRANCH}' is not 'main'. Main-gate enforcement bypassed."
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "Evaluating Gatekeeper invariant for branch 'main' (Commit: ${COMMIT_SHA:0:8})..."
display_summary

if verify_all_targets_passed "${COMMIT_SHA}"; then
    log_success "MAIN BRANCH GATEWAY CLEARED! All 10 OS test targets passed for commit ${COMMIT_SHA:0:8}."
    exit "${EXIT_CODE_SUCCESS}"
else
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD} [GATEKEEPER REJECTION] MAIN BRANCH UPDATE PROHIBITED!                          ${COLOR_RESET}"
    echo -e "${COLOR_RED} Mandate violation: All 10 OS targets must pass before updating 'main'.          ${COLOR_RESET}"
    echo -e "${COLOR_RED} Run .agents/scripts/run-os-matrix.sh to test and record results for pending OSs. ${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    exit "${EXIT_CODE_GATE_BLOCKED}"
fi
