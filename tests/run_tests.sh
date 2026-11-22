#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/run_tests.sh
# Purpose: Master test suite runner executing all modular unit/integration tests.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

main() {
    echo "================================================================="
    echo "         LINUX HARDENING SETUP - AUTOMATED TEST RUNNER           "
    echo "================================================================="
    echo "Repository Root : ${REPO_ROOT}"
    echo "Timestamp       : $(date '+%Y-%m-%d %H:%M:%S.%3N %Z')"
    echo "================================================================="
    echo ""

    local test_modules=(
        "${TEST_DIR}/test_backup_timestamp.sh"
        "${TEST_DIR}/test_iam_resolution.sh"
        "${TEST_DIR}/test_config_generator.sh"
        "${TEST_DIR}/test_cli_flags.sh"
        "${TEST_DIR}/test_style_guide.sh"
    )

    local total_modules="${#test_modules[@]}"
    local passed_modules=0
    local failed_modules=0

    for module in "${test_modules[@]}"; do
        local module_name
        module_name="$(basename "${module}")"
        echo "-----------------------------------------------------------------"
        echo "Running Module: ${module_name}"
        echo "-----------------------------------------------------------------"

        if bash "${module}"; then
            passed_modules=$((passed_modules + 1))
            echo -e "[ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${module_name} completed cleanly."
        else
            failed_modules=$((failed_modules + 1))
            echo -e "[ ${COLOR_RED}FAIL${COLOR_RESET} ] ${module_name} encountered test failures."
        fi
        echo ""
    done

    echo "================================================================="
    echo "                     TEST EXECUTION SUMMARY                      "
    echo "================================================================="
    echo "Total Test Modules : ${total_modules}"
    echo -e "Passed Modules     : ${COLOR_GREEN}${passed_modules}${COLOR_RESET}"
    if (( failed_modules > 0 )); then
        echo -e "Failed Modules     : ${COLOR_RED}${failed_modules}${COLOR_RESET}"
        echo "================================================================="
        exit 1
    else
        echo -e "Failed Modules     : ${COLOR_GREEN}0${COLOR_RESET}"
        echo "================================================================="
        echo -e "${COLOR_GREEN}All test suites passed successfully!${COLOR_RESET}"
        exit 0
    fi
}

main "$@"
