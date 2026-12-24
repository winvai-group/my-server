#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_backup_timestamp.sh
# Purpose: Unit tests for millisecond backup timestamps and manifest logging.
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

run_backup_tests() {
    echo "=== Running Backup Subsystem & Millisecond Timestamp Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    trap 'cleanup_test_sandbox "${sandbox}"' EXIT

    # Override backup base directory to sandbox
    BACKUP_RUN_DIR=""
    local custom_backup_base="${sandbox}/backups"
    mkdir -p "${custom_backup_base}"
    export BACKUP_BASE_DIR="${custom_backup_base}"

    # Test 1: init_backup_directory timestamp precision
    local timestamp
    timestamp="$(date '+%Y%m%d-%H%M%S.%3N')"
    assert_match '^[0-9]{8}-[0-9]{6}\.[0-9]{3}$' "${timestamp}" \
        "Timestamp format contains date, time, and 3-digit milliseconds"

    # Test 2: Backup directory creation with millisecond suffix via init_backup_directory
    init_backup_directory
    assert_dir_exists "${BACKUP_RUN_DIR}" \
        "Backup run directory created successfully with millisecond timestamp"
    assert_file_exists "${BACKUP_RUN_DIR}/manifest.log" \
        "Manifest log initialized in backup run directory"
    assert_match '^.*/hardening-[0-9]{8}-[0-9]{6}\.[0-9]{3}$' "${BACKUP_RUN_DIR}" \
        "Backup run directory matches pattern 'hardening-YYYYMMDD-HHMMSS.NNN'"

    # Test 3: backup_config_file manifest timestamp format
    local test_config="${sandbox}/sample.conf"
    echo "SAMPLE_PARAM=123" > "${test_config}"
    chmod 640 "${test_config}"

    backup_config_file "${test_config}"

    local manifest_content
    manifest_content="$(cat "${BACKUP_RUN_DIR}/manifest.log")"
    assert_match '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\|' "${manifest_content}" \
        "Manifest entry timestamp contains 3-digit millisecond resolution"

    # Test 4: Manifest entry contains correct file path and sha256 hash
    local expected_hash
    expected_hash="$(sha256sum "${test_config}" | awk '{print $1}')"
    assert_match "${expected_hash}" "${manifest_content}" \
        "Manifest entry records valid SHA-256 hash of backed-up file"
    assert_match "${test_config}" "${manifest_content}" \
        "Manifest entry records absolute target file path"

    # Test 5: Rollback restoration via restore_backup
    echo "SAMPLE_PARAM=MODIFIED_UNWANTED_VALUE" > "${test_config}"
    local tampered_content
    tampered_content="$(cat "${test_config}")"
    assert_equals "SAMPLE_PARAM=MODIFIED_UNWANTED_VALUE" "${tampered_content}" \
        "File successfully modified prior to rollback test"

    restore_backup "${BACKUP_RUN_DIR}"

    local restored_content
    restored_content="$(cat "${test_config}")"
    assert_equals "SAMPLE_PARAM=123" "${restored_content}" \
        "Rollback via restore_backup successfully restored original file content"

    local restored_perms
    restored_perms="$(stat -c '%a' "${test_config}")"
    assert_equals "640" "${restored_perms}" \
        "Rollback via restore_backup successfully preserved original file permissions (640)"

    # Test 6: Repeated backup_config_file on a relative symlink preserves initial snapshot
    # without failing with 'cp: not writing through dangling symlink' (e.g. /etc/resolv.conf)
    local sym_dir="${sandbox}/etc"
    local sym_target_dir="${sandbox}/run/resolve"
    local sym_target="${sym_target_dir}/stub-resolv.conf"
    local sym_file="${sym_dir}/resolv.conf"
    mkdir -p "${sym_dir}" "${sym_target_dir}"
    echo "nameserver 127.0.0.53" > "${sym_target}"
    ln -s "../run/resolve/stub-resolv.conf" "${sym_file}"

    backup_config_file "${sym_file}"
    rm -f "${sym_file}"
    echo "nameserver 9.9.9.9" > "${sym_file}"

    local repeat_rc=0
    backup_config_file "${sym_file}" > /dev/null 2>&1 || repeat_rc=$?
    assert_equals "0" "${repeat_rc}" \
        "Repeated backup_config_file on previously backed-up symlink succeeds cleanly"
    assert_equals "1" "$(test -L "${BACKUP_RUN_DIR}${sym_file}" && echo 1 || echo 0)" \
        "Repeated backup_config_file preserves original symlink snapshot"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_backup_tests
    echo ""
    echo "Backup Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
