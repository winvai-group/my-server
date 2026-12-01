#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/framework.sh
# Purpose: Shared test harness, assertion utilities, and sandbox fixtures.
# ==============================================================================

# Include guard
if [[ -n "${_LINUX_HARDENING_TEST_FRAMEWORK_LOADED:-}" ]]; then
    if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
        return 0
    fi
    exit 0
fi
readonly _LINUX_HARDENING_TEST_FRAMEWORK_LOADED=1

TEST_COUNT=0
TEST_PASSED=0
TEST_FAILED=0

COLOR_GREEN="\033[0;32m"
COLOR_RED="\033[0;31m"
COLOR_YELLOW="\033[0;33m"
# shellcheck disable=SC2034
COLOR_BLUE="\033[0;34m"
COLOR_RESET="\033[0m"

log_test_pass() {
    local desc="$1"
    TEST_COUNT=$((TEST_COUNT + 1))
    TEST_PASSED=$((TEST_PASSED + 1))
    echo -e "  [ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${desc}"
}

log_test_fail() {
    local desc="$1"
    local reason="${2:-}"
    TEST_COUNT=$((TEST_COUNT + 1))
    TEST_FAILED=$((TEST_FAILED + 1))
    echo -e "  [ ${COLOR_RED}FAIL${COLOR_RESET} ] ${desc}"
    if [[ -n "${reason}" ]]; then
        echo -e "         ${COLOR_YELLOW}Detail: ${reason}${COLOR_RESET}"
    fi
}

assert_equals() {
    local expected="$1"
    local actual="$2"
    local desc="$3"

    if [[ "${expected}" == "${actual}" ]]; then
        log_test_pass "${desc}"
    else
        log_test_fail "${desc}" "Expected '${expected}', got '${actual}'"
    fi
}

assert_match() {
    local pattern="$1"
    local actual="$2"
    local desc="$3"

    if [[ "${actual}" =~ ${pattern} ]]; then
        log_test_pass "${desc}"
    else
        log_test_fail "${desc}" "Value '${actual}' did not match pattern '${pattern}'"
    fi
}

assert_file_exists() {
    local file_path="$1"
    local desc="$2"

    if [[ -f "${file_path}" ]]; then
        log_test_pass "${desc}"
    else
        log_test_fail "${desc}" "File '${file_path}' does not exist"
    fi
}

assert_dir_exists() {
    local dir_path="$1"
    local desc="$2"

    if [[ -d "${dir_path}" ]]; then
        log_test_pass "${desc}"
    else
        log_test_fail "${desc}" "Directory '${dir_path}' does not exist"
    fi
}

# Create an isolated temporary directory for testing
create_test_sandbox() {
    mktemp -d "/tmp/hardening-test-sandbox.XXXXXX"
}

# Safely cleanup temporary directory
cleanup_test_sandbox() {
    local sandbox="$1"
    if [[ -n "${sandbox}" && -d "${sandbox}" && "${sandbox}" =~ ^/tmp/hardening-test-sandbox ]]; then
        rm -rf "${sandbox}"
    fi
}
