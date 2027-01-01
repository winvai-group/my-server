#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_ssh_fail_closed.sh
# Purpose: Unit tests for WP-04 fail-closed post-hardening SSH verification
#          and Phase 2 rollback-on-failure behavior.
# ==============================================================================
# shellcheck disable=SC2030,SC2031,SC2317

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# Source deploy.sh directly so kcov tracks real function coverage (not a /tmp sed copy).
# shellcheck source=deploy.sh
source "${REPO_ROOT}/deploy.sh"

run_ssh_fail_closed_tests() {
    echo "=== Running WP-04 Fail-Closed SSH Verification & Phase 2 Rollback Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # 1. Missing private key MUST fail closed with EXIT_ERR_SECURITY (6)
    local rc=0
    local out=""
    out="$(
        export RUN_VERIFY_ONLY=false ROLLBACK_DIR="" TARGET_PHASE="" TARGET_SSH_PORT=2222 TARGET_ADMIN_USER="secadmin" SERVER_IP="203.0.113.10"
        # shellcheck disable=SC2329
        resolve_ssh_key_file() { echo "${sandbox}/nonexistent_key"; }
        # shellcheck disable=SC2329
        append_ssh_extra_opts() { return 0; }
        verify_post_hardening_ssh 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "verify_post_hardening_ssh fails with EXIT_ERR_SECURITY on missing key"
    assert_match '\[FAIL\] SSH Key Availability' "${out}" "verify_post_hardening_ssh logs FAIL for missing key"

    # 2. Failed independent SSH login MUST fail closed and pass ControlMaster=no
    local fake_key="${sandbox}/id_ed25519"
    printf 'dummy\n' > "${fake_key}"
    chmod 600 "${fake_key}"
    local ssh_log="${sandbox}/ssh_opts.log"
    local mock_bin="${sandbox}/bin"
    local orig_path="${PATH}"
    export PORT_SSH_DEFAULT
    mkdir -p "${mock_bin}"
    cat << 'EOF' > "${mock_bin}/ssh"
#!/bin/bash
printf '%s\n' "$*" >> "${MOCK_SSH_LOG}"
exit 255
EOF
    chmod +x "${mock_bin}/ssh"

    : > "${ssh_log}"
    rc=0
    out="$(
        export PATH="${mock_bin}:${orig_path}" MOCK_SSH_LOG="${ssh_log}"
        export RUN_VERIFY_ONLY=false ROLLBACK_DIR="" TARGET_PHASE="" TARGET_SSH_PORT=2222 TARGET_ADMIN_USER="secadmin" SERVER_IP="203.0.113.10" SSH_EXTRA_OPTS=""
        # shellcheck disable=SC2329
        resolve_ssh_key_file() { echo "${fake_key}"; }
        # shellcheck disable=SC2329
        append_ssh_extra_opts() { return 0; }
        verify_post_hardening_ssh 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "verify_post_hardening_ssh fails closed when independent SSH login fails"
    assert_match 'ControlMaster=no' "$(< "${ssh_log}")" "verify_post_hardening_ssh disables ControlMaster socket reuse"
    assert_match 'ControlPath=none' "$(< "${ssh_log}")" "verify_post_hardening_ssh sets ControlPath=none"

    # 3. Full happy path passes when auth returns target user, sudo succeeds, port 22 rejected, root rejected
    cat << 'EOF' > "${mock_bin}/ssh"
#!/bin/bash
args="$*"
if [[ "${args}" == *"-p ${PORT_SSH_DEFAULT} "* ]]; then exit 255; fi
if [[ "${args}" == *"root@"* ]]; then exit 255; fi
if [[ "${args}" == *"whoami; hostname"* ]]; then
    printf 'secadmin\nserver.local\n'
    exit 0
fi
if [[ "${args}" == *"sudo -n true"* ]]; then exit 0; fi
exit 255
EOF
    chmod +x "${mock_bin}/ssh"
    rc=0
    out="$(
        export PATH="${mock_bin}:${orig_path}"
        export RUN_VERIFY_ONLY=false ROLLBACK_DIR="" TARGET_PHASE="" TARGET_SSH_PORT=2222 TARGET_ADMIN_USER="secadmin" ALLOW_PASSWORDLESS_SUDO="true" SERVER_IP="203.0.113.10" SSH_EXTRA_OPTS=""
        # shellcheck disable=SC2329
        resolve_ssh_key_file() { echo "${fake_key}"; }
        # shellcheck disable=SC2329
        append_ssh_extra_opts() { return 0; }
        verify_post_hardening_ssh 2>&1
    )" || rc=$?
    assert_equals "0" "${rc}" "verify_post_hardening_ssh passes all 4 checks on valid hardened target"
    assert_match '\[PASS\] Legacy Port 22 Check' "${out}" "verify_post_hardening_ssh logs PASS for closed port 22"
    assert_match '\[PASS\] Root Login Check' "${out}" "verify_post_hardening_ssh logs PASS for rejected root login"

    # 4. Negative check: if port 22 STILL accepts connections, verify_post_hardening_ssh MUST fail
    cat << 'EOF' > "${mock_bin}/ssh"
#!/bin/bash
args="$*"
if [[ "${args}" == *"-p ${PORT_SSH_DEFAULT} "* ]]; then exit 0; fi
if [[ "${args}" == *"root@"* ]]; then exit 255; fi
if [[ "${args}" == *"whoami; hostname"* ]]; then
    printf 'secadmin\nserver.local\n'
    exit 0
fi
if [[ "${args}" == *"sudo -n true"* ]]; then exit 0; fi
exit 255
EOF
    chmod +x "${mock_bin}/ssh"
    rc=0
    out="$(
        export PATH="${mock_bin}:${orig_path}"
        export RUN_VERIFY_ONLY=false ROLLBACK_DIR="" TARGET_PHASE="" TARGET_SSH_PORT=2222 TARGET_ADMIN_USER="secadmin" ALLOW_PASSWORDLESS_SUDO="true" SERVER_IP="203.0.113.10" SSH_EXTRA_OPTS=""
        # shellcheck disable=SC2329
        resolve_ssh_key_file() { echo "${fake_key}"; }
        # shellcheck disable=SC2329
        append_ssh_extra_opts() { return 0; }
        verify_post_hardening_ssh 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "verify_post_hardening_ssh fails if legacy port 22 still accepts login"

    # 4b. Negative check: root login accepted on TARGET_SSH_PORT MUST fail
    cat << 'EOF' > "${mock_bin}/ssh"
#!/bin/bash
args="$*"
if [[ "${args}" == *"-p ${PORT_SSH_DEFAULT} "* ]]; then exit 255; fi
if [[ "${args}" == *"root@"* ]]; then exit 0; fi
if [[ "${args}" == *"whoami; hostname"* ]]; then
    printf 'secadmin\nserver.local\n'
    exit 0
fi
if [[ "${args}" == *"sudo -n true"* ]]; then exit 0; fi
exit 255
EOF
    chmod +x "${mock_bin}/ssh"
    rc=0
    out="$(
        export PATH="${mock_bin}:${orig_path}"
        export RUN_VERIFY_ONLY=false ROLLBACK_DIR="" TARGET_PHASE="" TARGET_SSH_PORT=2222 TARGET_ADMIN_USER="secadmin" ALLOW_PASSWORDLESS_SUDO="true" SERVER_IP="203.0.113.10" SSH_EXTRA_OPTS=""
        # shellcheck disable=SC2329
        resolve_ssh_key_file() { echo "${fake_key}"; }
        # shellcheck disable=SC2329
        append_ssh_extra_opts() { return 0; }
        verify_post_hardening_ssh 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "verify_post_hardening_ssh fails if root login accepted on target port"

    # 4c. attempt_remote_rollback executes setup.sh from live remote_temp_dir with sudo -S stdin
    local rb_cmd_log="${sandbox}/rb_cmd.log"
    : > "${rb_cmd_log}"
    rc=0
    (
        export CONNECT_USER="ubuntu" INITIAL_PRIVILEGE_ESCALATION="sudo_password" SUDO_PASSWORD="test-sudo-pw"
        # shellcheck disable=SC2329
        run_remote_ssh_with_stdin() {
            printf 'STDIN_CMD:%s\n' "$2" >> "${rb_cmd_log}"
            return 0
        }
        attempt_remote_rollback "/var/backups/hardening-20270101-000000.001" "/tmp/hardening.AbCdEf" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "attempt_remote_rollback succeeds when valid remote staging dir is provided"
    assert_match 'cd /tmp/hardening\.AbCdEf && sudo -S -p .* \./setup\.sh --rollback /var/backups/hardening-20270101-000000\.001' "$(< "${rb_cmd_log}")" "attempt_remote_rollback runs setup.sh from remote_temp_dir with sudo -S"

    # 5. Phase 2 source contract: restore_backup invoked on restart / port 22 / target port failures
    local phase2_src
    phase2_src="$(< "${REPO_ROOT}/lib/phase2_ssh.sh")"
    local rb_count
    # shellcheck disable=SC2016
    rb_count="$(grep -c 'restore_backup "${BACKUP_RUN_DIR}"' <<< "${phase2_src}" || true)"
    if ((rb_count >= 5)); then
        log_test_pass "lib/phase2_ssh.sh triggers restore_backup on syntax, restart, port-22, and target-port failures (${rb_count} sites)"
    else
        log_test_fail "lib/phase2_ssh.sh triggers restore_backup on failure paths" "Expected >=5 sites, found ${rb_count}"
    fi

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_ssh_fail_closed_tests
    echo ""
    echo "SSH Fail-Closed Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
