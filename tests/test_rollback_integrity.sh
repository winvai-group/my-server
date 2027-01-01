#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_rollback_integrity.sh
# Purpose: Integrity, NEW-file cleanup, traversal guard, and legacy manifest
#          tests for backup_config_file() and restore_backup() (WP-04 / M-2).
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

_ROLLBACK_TEST_SANDBOX=""

cleanup_rollback_test_sandbox() {
    if [[ -n "${_ROLLBACK_TEST_SANDBOX}" ]]; then
        cleanup_test_sandbox "${_ROLLBACK_TEST_SANDBOX}"
        _ROLLBACK_TEST_SANDBOX=""
    fi
}

run_rollback_integrity_tests() {
    echo "=== Running Rollback Integrity & NEW-File Cleanup Tests (WP-04) ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    _ROLLBACK_TEST_SANDBOX="${sandbox}"
    trap cleanup_rollback_test_sandbox EXIT

    local custom_backup_base="${sandbox}/backups"
    mkdir -p "${custom_backup_base}"
    export BACKUP_BASE_DIR="${custom_backup_base}"
    BACKUP_RUN_DIR=""

    # 1. Valid BACKUP restore verifies SHA-256 and restores content + perms
    local orig_file="${sandbox}/existing.conf"
    printf 'ORIGINAL=1\n' > "${orig_file}"
    chmod 640 "${orig_file}"
    backup_config_file "${orig_file}"
    printf 'MUTATED=2\n' > "${orig_file}"
    restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1
    assert_equals "ORIGINAL=1" "$(cat "${orig_file}")" "Valid backup restores original file content"
    assert_equals "640" "$(stat -c '%a' "${orig_file}")" "Valid backup restores original file permissions"

    # 2. Tampered backup file (SHA-256 mismatch) MUST fail and MUST NOT overwrite target
    printf 'CORRUPTED_SNAPSHOT\n' > "${BACKUP_RUN_DIR}${orig_file}"
    printf 'KEEP_ME_SAFE\n' > "${orig_file}"
    local rc=0
    (restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1) || rc=$?
    if ((rc != 0)); then
        log_test_pass "restore_backup fails closed on SHA-256 mismatch"
    else
        log_test_fail "restore_backup fails closed on SHA-256 mismatch" "Exited 0 despite corrupted snapshot"
    fi
    assert_equals "KEEP_ME_SAFE" "$(cat "${orig_file}")" "restore_backup does NOT overwrite target with corrupted snapshot"

    # 3. NEW marker created for nonexistent file, deduplicated, and deleted on rollback
    BACKUP_RUN_DIR=""
    local new_file="${sandbox}/created-dropin.conf"
    backup_config_file "${new_file}"
    backup_config_file "${new_file}"
    local new_count
    new_count="$(grep -c "|NEW|000|root:root|${new_file}$" "${BACKUP_RUN_DIR}/manifest.log" || true)"
    assert_equals "1" "${new_count}" "backup_config_file records exactly one NEW entry for nonexistent path"
    printf 'DROPIN=1\n' > "${new_file}"
    restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1
    if [[ ! -e "${new_file}" ]]; then
        log_test_pass "restore_backup removes file created during hardening run (NEW marker)"
    else
        log_test_fail "restore_backup removes file created during hardening run (NEW marker)" "File still exists: ${new_file}"
    fi

    # 4. Invalid SHA-256 literal in manifest fails closed
    BACKUP_RUN_DIR=""
    init_backup_directory
    printf '2026-12-29 00:00:00.000|not-a-sha256|644|root:root|%s\n' "${orig_file}" > "${BACKUP_RUN_DIR}/manifest.log"
    rc=0
    (restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1) || rc=$?
    if ((rc != 0)); then
        log_test_pass "restore_backup rejects invalid SHA-256 literal in manifest"
    else
        log_test_fail "restore_backup rejects invalid SHA-256 literal in manifest" "Exited 0 on bad hash literal"
    fi

    # 5. Path traversal segment in manifest fails closed
    printf '2026-12-29 00:00:00.000|NEW|000|root:root|/tmp/../etc/passwd\n' > "${BACKUP_RUN_DIR}/manifest.log"
    rc=0
    (restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1) || rc=$?
    if ((rc != 0)); then
        log_test_pass "restore_backup refuses path traversal segment in manifest"
    else
        log_test_fail "restore_backup refuses path traversal segment in manifest" "Exited 0 on traversal path"
    fi

    # 6. Legacy 5-column manifest without NEW entries still restores cleanly
    BACKUP_RUN_DIR=""
    local legacy_file="${sandbox}/legacy.conf"
    printf 'LEGACY=ok\n' > "${legacy_file}"
    chmod 600 "${legacy_file}"
    backup_config_file "${legacy_file}"
    printf 'LEGACY=broken\n' > "${legacy_file}"
    rc=0
    (restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1) || rc=$?
    assert_equals "0" "${rc}" "Legacy manifest without NEW entries restores cleanly"
    assert_equals "LEGACY=ok" "$(cat "${legacy_file}")" "Legacy manifest restores original file content"

    # 7. WP-08 Bug 1-5: nginx.service.d daemon-reload, STATE|apport, NEW_SWAP swapoff+rm,
    #    PRE_UFW_ACTIVE=false disable, PRE_SSH_SOCKET_ENABLED=true restore, idempotent double rollback
    BACKUP_RUN_DIR=""
    init_backup_directory
    local swap_file="${sandbox}/fake-swapfile"
    printf 'swap\n' > "${swap_file}"
    record_backup_marker "NEW_SWAP" "${swap_file}"
    record_backup_marker "STATE" "apport.service"
    # Never record real /etc/* paths as NEW in unit tests (on CI runners /etc/ufw/user.rules exists & is root-owned).
    local rb_nginx_rule_check
    rb_nginx_rule_check="$(grep -nE '/etc/systemd/system/nginx\.service\.d/\*' "${REPO_ROOT}/lib/common.sh" || true)"
    assert_match 'touch_nginx=true' "${rb_nginx_rule_check}" "restore_backup marks touch_nginx=true for nginx.service.d drop-ins"
    local rb_reload_check
    rb_reload_check="$(grep -nE 'systemctl daemon-reload' -B 2 "${REPO_ROOT}/lib/common.sh" || true)"
    assert_match 'touch_nginx' "${rb_reload_check}" "restore_backup includes touch_nginx in daemon-reload condition"
    printf 'PRE_UFW_ACTIVE=false\nPRE_SSH_SOCKET_ENABLED=true\nPRE_SSH_SOCKET_ACTIVE=true\nPRE_APPORT_ENABLED=enabled\nPRE_APPORT_ACTIVE=true\nPRE_HOSTNAME=orig-host\nPRE_TIMEZONE=Etc/UTC\n' > "${BACKUP_RUN_DIR}/state.env"

    local rb_mock="${sandbox}/rb_bin"
    local rb_log="${sandbox}/rb_calls.log"
    mkdir -p "${rb_mock}"
    : > "${rb_log}"
    cat << 'EOF' > "${rb_mock}/swapoff"
#!/bin/bash
printf 'swapoff %s\n' "$*" >> "${MOCK_RB_LOG}"
exit 0
EOF
    cat << 'EOF' > "${rb_mock}/systemctl"
#!/bin/bash
printf 'systemctl %s\n' "$*" >> "${MOCK_RB_LOG}"
exit 0
EOF
    cat << 'EOF' > "${rb_mock}/ufw"
#!/bin/bash
printf 'ufw %s\n' "$*" >> "${MOCK_RB_LOG}"
exit 0
EOF
    cat << 'EOF' > "${rb_mock}/hostnamectl"
#!/bin/bash
if [[ "${1:-}" == "--static" ]]; then echo "changed-host"; exit 0; fi
printf 'hostnamectl %s\n' "$*" >> "${MOCK_RB_LOG}"
exit 0
EOF
    cat << 'EOF' > "${rb_mock}/timedatectl"
#!/bin/bash
if [[ "${1:-}" == "show" ]]; then echo "America/New_York"; exit 0; fi
printf 'timedatectl %s\n' "$*" >> "${MOCK_RB_LOG}"
exit 0
EOF
    chmod +x "${rb_mock}"/*

    local rb_out=""
    rb_out="$(PATH="${rb_mock}:${PATH}" MOCK_RB_LOG="${rb_log}" restore_backup "${BACKUP_RUN_DIR}" 2>&1)"
    assert_match 'does NOT revert APT package upgrades' "${rb_out}" "restore_backup emits explicit rollback limit disclaimer"
    if [[ ! -e "${swap_file}" ]]; then
        log_test_pass "restore_backup removes NEW_SWAP file"
    else
        log_test_fail "restore_backup removes NEW_SWAP file" "Swapfile still exists"
    fi
    local rb_calls
    rb_calls="$(< "${rb_log}")"
    assert_match "swapoff ${swap_file}" "${rb_calls}" "restore_backup runs swapoff on NEW_SWAP"
    assert_match 'systemctl unmask apport\.service' "${rb_calls}" "restore_backup unmasks apport.service from STATE marker"
    assert_match 'systemctl enable apport\.service' "${rb_calls}" "restore_backup re-enables originally enabled apport.service"
    assert_match 'hostnamectl set-hostname orig-host' "${rb_calls}" "restore_backup restores original hostname from state.env"
    assert_match 'timedatectl set-timezone Etc/UTC' "${rb_calls}" "restore_backup restores original timezone from state.env"

    # Double rollback must succeed idempotently
    rc=0
    (PATH="${rb_mock}:${PATH}" MOCK_RB_LOG="${rb_log}" restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1) || rc=$?
    assert_equals "0" "${rc}" "restore_backup runs cleanly twice (idempotent rollback)"

    cleanup_rollback_test_sandbox
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_rollback_integrity_tests
    echo ""
    echo "Rollback Integrity Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
