#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_hosts_and_append.sh
# Purpose: Unit tests for append_line_safely and update_hosts_file (M1 + A1).
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=lib/phase1_iam.sh
source "${REPO_ROOT}/lib/phase1_iam.sh"

test_append_line_safely() {
    echo "=== Running append_line_safely Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # Case 1: Non-empty file missing trailing newline
    local no_nl="${sandbox}/no_nl.txt"
    printf '127.0.0.1 localhost' > "${no_nl}"
    append_line_safely "${no_nl}" "127.0.1.1 web01.example.com web01"
    local expected_no_nl
    expected_no_nl=$'127.0.0.1 localhost\n127.0.1.1 web01.example.com web01'
    assert_equals "${expected_no_nl}" "$(< "${no_nl}")" \
        "append_line_safely inserts newline before appending to file missing trailing newline"

    # Case 2: Empty file (0 bytes)
    local empty_file="${sandbox}/empty.txt"
    : > "${empty_file}"
    append_line_safely "${empty_file}" "umask 027"
    local line_count_empty
    line_count_empty="$(wc -l < "${empty_file}" | tr -d '[:space:]')"
    assert_equals "1" "${line_count_empty}" \
        "append_line_safely writes single line without blank prefix on empty file"
    assert_equals "umask 027" "$(< "${empty_file}")" \
        "append_line_safely preserves exact content on empty file"

    # Case 3: Existing file with trailing newline
    local with_nl="${sandbox}/with_nl.txt"
    printf 'line1\n' > "${with_nl}"
    append_line_safely "${with_nl}" "line2"
    local line_count_with_nl
    line_count_with_nl="$(wc -l < "${with_nl}" | tr -d '[:space:]')"
    assert_equals "2" "${line_count_with_nl}" \
        "append_line_safely does not insert duplicate blank line when trailing newline exists"
    assert_equals $'line1\nline2' "$(< "${with_nl}")" \
        "append_line_safely appends cleanly after existing newline"

    # Case 4: Non-existent file and special printf characters
    local missing_file="${sandbox}/subdir/new_file.txt"
    append_line_safely "${missing_file}" "percent=%s backslash=\\t"
    assert_file_exists "${missing_file}" "append_line_safely creates missing file and parent dir"
    assert_equals 'percent=%s backslash=\t' "$(< "${missing_file}")" \
        "append_line_safely writes literal percent and backslash sequences safely"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_update_hosts_file() {
    echo "=== Running update_hosts_file Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # Case 1: SolusVM-style file missing trailing newline and lacking 127.0.1.1
    local solus_hosts="${sandbox}/hosts_no_nl"
    printf '127.0.0.1 localhost\n203.0.113.10 vps1.example.com' > "${solus_hosts}"
    update_hosts_file "${solus_hosts}" "web01.example.com"
    assert_equals $'127.0.0.1 localhost\n203.0.113.10 vps1.example.com\n127.0.1.1 web01.example.com web01' \
        "$(< "${solus_hosts}")" \
        "update_hosts_file repairs missing trailing newline and appends 127.0.1.1 on new line"

    # Case 2: Repair pre-existing concatenated line '<ip><hostname>127.0.1.1 ...'
    local glued_hosts="${sandbox}/hosts_glued"
    printf '127.0.0.1 localhost\n203.0.113.10 vps1.example.com127.0.1.1 old.example.com old\n' > "${glued_hosts}"
    update_hosts_file "${glued_hosts}" "web02.example.com"
    assert_equals $'127.0.0.1 localhost\n203.0.113.10 vps1.example.com\n127.0.1.1 web02.example.com web02' \
        "$(< "${glued_hosts}")" \
        "update_hosts_file splits concatenated <ip><host>127.0.1.1 line and updates target hostname"

    # Case 3: Replace existing 127.0.1.1 entry in-place
    local existing_hosts="${sandbox}/hosts_existing"
    printf '127.0.0.1 localhost\n127.0.1.1 old.hardened.local old\n::1 localhost\n' > "${existing_hosts}"
    update_hosts_file "${existing_hosts}" "app.example.com"
    assert_equals $'127.0.0.1 localhost\n127.0.1.1 app.example.com app\n::1 localhost' \
        "$(< "${existing_hosts}")" \
        "update_hosts_file updates existing 127.0.1.1 entry in-place"

    # Case 4: Single-label hostname omits redundant short_hostname
    local single_hosts="${sandbox}/hosts_single"
    printf '127.0.0.1 localhost\n' > "${single_hosts}"
    update_hosts_file "${single_hosts}" "clone-test-u2404ser64b"
    assert_equals $'127.0.0.1 localhost\n127.0.1.1 clone-test-u2404ser64b' \
        "$(< "${single_hosts}")" \
        "update_hosts_file omits redundant short hostname when short_hostname == target_hostname"

    # Case 5: Idempotency on repeat runs (only one 127.0.1.1 line)
    update_hosts_file "${single_hosts}" "clone-test-u2404ser64b"
    local count_127011
    count_127011="$(grep -c '^127\.0\.1\.1 ' "${single_hosts}" || true)"
    assert_equals "1" "${count_127011}" \
        "update_hosts_file is idempotent across repeat runs"

    # Case 6: Space-separated concatenated 127.0.1.1 and inline comment preservation
    local spaced_hosts="${sandbox}/hosts_spaced"
    printf '127.0.0.1 localhost # keep 127.0.1.1 comment\n203.0.113.10 vps1.example.com 127.0.1.1 stale.local\n' > "${spaced_hosts}"
    update_hosts_file "${spaced_hosts}" "web03.example.com"
    assert_equals $'127.0.0.1 localhost # keep 127.0.1.1 comment\n203.0.113.10 vps1.example.com\n127.0.1.1 web03.example.com web03' \
        "$(< "${spaced_hosts}")" \
        "update_hosts_file splits space-separated 127.0.1.1 while preserving inline comments"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    test_append_line_safely
    test_update_hosts_file
    echo ""
    echo "Hosts & Safe Append Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
