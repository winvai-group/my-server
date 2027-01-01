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
        "${TEST_DIR}/test_rollback_integrity.sh"
        "${TEST_DIR}/test_iam_resolution.sh"
        "${TEST_DIR}/test_hosts_and_append.sh"
        "${TEST_DIR}/test_config_generator.sh"
        "${TEST_DIR}/test_port_conflict.sh"
        "${TEST_DIR}/test_verify_checks.sh"
        "${TEST_DIR}/test_dns_bootstrap.sh"
        "${TEST_DIR}/test_template_rendering.sh"
        "${TEST_DIR}/test_cli_flags.sh"
        "${TEST_DIR}/test_cli_flags_extended.sh"
        "${TEST_DIR}/test_deploy_bundle_contents.sh"
        "${TEST_DIR}/test_ufw_reconcile.sh"
        "${TEST_DIR}/test_ssh_fail_closed.sh"
        "${TEST_DIR}/test_deploy_repeat_run.sh"
        "${TEST_DIR}/test_workflow_matrix.sh"
        "${TEST_DIR}/test_workflow_and_vmware_units.sh"
        "${TEST_DIR}/test_multiprofile_matrix.sh"
        "${TEST_DIR}/test_workflow_automation.sh"
        "${TEST_DIR}/test_remediation_contracts.sh"
        "${TEST_DIR}/test_coverage_deep.sh"
        "${TEST_DIR}/test_phase_and_common_units.sh"
        "${TEST_DIR}/test_security_modules.sh"
        "${TEST_DIR}/test_style_guide.sh"
    )

    # Use an isolated temporary HOME/.ssh fixture if caller lacks ~/.ssh/id_ed25519.pub
    # (never mutate the operator's real ~/.ssh directory).
    local temp_home=""
    if [[ ! -f "${HOME}/.ssh/id_ed25519.pub" ]]; then
        temp_home="$(mktemp -d /tmp/lhs-test-home.XXXXXX)"
        mkdir -p "${temp_home}/.ssh"
        chmod 700 "${temp_home}/.ssh"
        echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${temp_home}/.ssh/id_ed25519.pub"
        chmod 644 "${temp_home}/.ssh/id_ed25519.pub"
        export HOME="${temp_home}"
    fi
    # shellcheck disable=SC2317,SC2329 # Invoked via EXIT trap
    cleanup_test_home() {
        if [[ -n "${temp_home}" && -d "${temp_home}" ]]; then
            rm -rf "${temp_home}"
        fi
    }
    trap cleanup_test_home EXIT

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
    if ((failed_modules > 0)); then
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
