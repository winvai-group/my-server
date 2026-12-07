#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/verify.sh
# Purpose: Comprehensive automated compliance verification test suite (PASS/FAIL).
# ==============================================================================

# Include guard
if [[ -n "${_LINUX_HARDENING_VERIFY_LOADED:-}" ]]; then
    # shellcheck disable=SC2317
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_VERIFY_LOADED=1

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"
# shellcheck source=lib/detect_os.sh
source "${LIB_DIR}/detect_os.sh"
# shellcheck source=lib/verify_network.sh
source "${LIB_DIR}/verify_network.sh"
# shellcheck source=lib/verify_system.sh
source "${LIB_DIR}/verify_system.sh"

TOTAL_TESTS=0
PASSED_TESTS=0
WARN_TESTS=0
FAILED_TESTS=0

report_result() {
    local test_name="$1"
    local status="$2"
    local details="$3"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    case "${status}" in
        PASS)
            PASSED_TESTS=$((PASSED_TESTS + 1))
            echo -e "  [ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${test_name} - ${details}"
            ;;
        WARN)
            WARN_TESTS=$((WARN_TESTS + 1))
            echo -e "  [ ${COLOR_YELLOW}WARN${COLOR_RESET} ] ${test_name} - ${details}"
            ;;
        *)
            FAILED_TESTS=$((FAILED_TESTS + 1))
            echo -e "  [ ${COLOR_RED}FAIL${COLOR_RESET} ] ${test_name} - ${details}"
            ;;
    esac
}

run_verification_suite() {
    TOTAL_TESTS=0
    PASSED_TESTS=0
    WARN_TESTS=0
    FAILED_TESTS=0
    local host_nginx_enabled="${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}"

    echo ""
    echo "================================================================="
    echo "       AUTOMATED SECURITY & HARDENING VERIFICATION REPORT        "
    echo "================================================================="
    echo "Timestamp : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "Host      : $(hostname -f 2> /dev/null || hostname)"
    echo "Kernel    : $(uname -r)"
    echo "================================================================="
    echo ""

    verify_listening_ports_section "${host_nginx_enabled}"
    verify_ssh_hardening_section
    verify_firewall_section
    verify_doh_dns_section
    verify_kernel_sysctl_section
    verify_mac_and_shm_section
    verify_nginx_section "${host_nginx_enabled}"
    verify_fail2ban_section
    verify_auditd_section
    verify_backup_and_restic_section
    verify_iam_and_hostname_section
    verify_lynis_section

    echo ""
    echo "================================================================="
    echo "                      VERIFICATION SUMMARY                       "
    echo "================================================================="
    echo "Total Tests Run : ${TOTAL_TESTS}"
    echo "Passed Tests    : ${PASSED_TESTS}"
    echo "Warnings        : ${WARN_TESTS}"
    echo "Failed Tests    : ${FAILED_TESTS}"
    echo "================================================================="

    if ((FAILED_TESTS > 0)); then
        echo -e "${COLOR_RED}Hardening verification failed with ${FAILED_TESTS} errors!${COLOR_RESET}"
        return "${EXIT_ERR_SECURITY}"
    elif ((WARN_TESTS > 0)); then
        echo -e "${COLOR_YELLOW}Security hardening verification passed with ${WARN_TESTS} warning(s).${COLOR_RESET}"
        return "${EXIT_SUCCESS}"
    else
        echo -e "${COLOR_GREEN}All security hardening and compliance checks PASSED!${COLOR_RESET}"
        return "${EXIT_SUCCESS}"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    load_config "${1:-config/server.conf}"
    validate_config
    detect_operating_system
    run_verification_suite
fi
