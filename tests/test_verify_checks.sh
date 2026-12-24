#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_verify_checks.sh
# Purpose: Unit tests for lib/verify.sh (PASS/WARN/FAIL accounting and strictness).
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
# shellcheck source=lib/verify.sh
source "${REPO_ROOT}/lib/verify.sh"
# shellcheck source=tests/verify_mock_helpers.sh
source "${TEST_DIR}/verify_mock_helpers.sh"

test_report_result_counters() {
    echo "=== Running report_result Status Counter Tests ==="

    TOTAL_TESTS=0
    PASSED_TESTS=0
    WARN_TESTS=0
    FAILED_TESTS=0

    report_result "Sample Pass" "PASS" "ok" > /dev/null
    report_result "Sample Warn" "WARN" "optional" > /dev/null
    report_result "Sample Fail" "FAIL" "broken" > /dev/null

    assert_equals "3" "${TOTAL_TESTS}" "report_result increments TOTAL_TESTS for all statuses"
    assert_equals "1" "${PASSED_TESTS}" "report_result increments PASSED_TESTS only for PASS"
    assert_equals "1" "${WARN_TESTS}" "report_result increments WARN_TESTS only for WARN (not PASS)"
    assert_equals "1" "${FAILED_TESTS}" "report_result increments FAILED_TESTS only for FAIL"
}

test_verify_strict_failures_on_real_host() {
    echo "=== Running Strict FAIL Verification Suite Tests (Real Host) ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}" "${sandbox}/backups"

    cat << 'EOF' > "${mock_bin}/ss"
#!/bin/bash
echo "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"
EOF
    cat << 'EOF' > "${mock_bin}/sshd"
#!/bin/bash
printf "permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication no\nport 22\n"
EOF
    cat << 'EOF' > "${mock_bin}/ufw"
#!/bin/bash
echo "Status: inactive"
EOF
    cat << 'EOF' > "${mock_bin}/dig"
#!/bin/bash
if [[ "${1:-}" == "@127.0.0.1" ]]; then exit 1; fi
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/sysctl"
#!/bin/bash
case "${2:-}" in
  net.ipv4.tcp_syncookies|kernel.kptr_restrict) echo "0" ;;
  fs.suid_dumpable) echo "2" ;;
  net.ipv4.tcp_congestion_control) echo "cubic" ;;
  *) echo "0" ;;
esac
EOF
    cat << 'EOF' > "${mock_bin}/aa-status"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/mount"
#!/bin/bash
echo "tmpfs on /dev/shm type tmpfs (rw,relatime)"
EOF
    cat << 'EOF' > "${mock_bin}/nginx"
#!/bin/bash
if [[ "${1:-}" == "-t" ]]; then exit 1; fi
if [[ "${1:-}" == "-T" ]]; then echo "worker_connections 512;"; exit 0; fi
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/systemctl"
#!/bin/bash
if [[ "${1:-}" == "show" ]]; then echo "NoNewPrivileges=no"; exit 0; fi
if [[ "${1:-}" == "is-active" ]]; then exit 0; fi
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/fail2ban-client"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/auditctl"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/id"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/ssh-keygen"
#!/bin/bash
exit 1
EOF
    chmod +x "${mock_bin}"/*

    local verify_rc=0
    local verify_out=""
    verify_out="$(
        PATH="${mock_bin}:/usr/bin:/bin"
        export PATH
        BACKUP_BASE_DIR="${sandbox}/backups"
        HOSTS_FILE="${sandbox}/missing_hosts"
        APT_UFW_PIN_FILE="${sandbox}/missing_pin"
        FAIL2BAN_JAIL_LOCAL="${sandbox}/missing_jail"
        FAIL2BAN_LOG_FILE="${sandbox}/missing_f2b_log"
        TARGET_SSH_PORT=2222
        TARGET_ADMIN_USER="nonexistent-test-admin"
        TARGET_HOSTNAME="server.hardened.local"
        TEST_EXTERNAL_DNS_IP="8.8.8.8"
        VERIFY_DOH_ATTEMPTS=1
        ALLOW_PASSWORDLESS_SUDO="false"
        is_container_env() { return 1; }
        run_verification_suite
    )" || verify_rc=$?

    assert_equals "${EXIT_ERR_SECURITY}" "${verify_rc}" \
        "run_verification_suite returns EXIT_ERR_SECURITY (${EXIT_ERR_SECURITY}) when critical checks fail"
    assert_match '\[ .*FAIL.* \] SSH AllowUsers' "${verify_out}" \
        "Missing AllowUsers in sshd -T returns FAIL"
    assert_match '\[ .*FAIL.* \] External Plaintext Port 53 TCP Block' "${verify_out}" \
        "TCP DNS leak returns FAIL"
    assert_match '\[ .*FAIL.* \] SUID Core Dump Restriction' "${verify_out}" \
        "fs.suid_dumpable=2 returns FAIL on real host"
    assert_match '\[ .*FAIL.* \] /dev/shm Mount Security' "${verify_out}" \
        "/dev/shm without nosuid,noexec,nodev returns FAIL on real host"
    assert_match '\[ .*FAIL.* \] Nginx Defensive Timeouts' "${verify_out}" \
        "Missing Nginx timeouts returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Fail2ban SSH Jail' "${verify_out}" \
        "Inactive fail2ban sshd jail returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Auditd IAM Rules' "${verify_out}" \
        "Missing auditctl identity rules returns FAIL on real host"
    assert_match '\[ .*FAIL.* \] Backup Snapshot' "${verify_out}" \
        "Missing backup snapshot manifest returns FAIL instead of false PASS"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_verify_container_warnings() {
    echo "=== Running Container WARN Behavior Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    create_hardened_mock_env "${sandbox}"
    cat << 'EOF' > "${sandbox}/bin/sysctl"
#!/bin/bash
case "${2:-}" in
  net.ipv4.tcp_syncookies|kernel.kptr_restrict) echo "1" ;;
  net.ipv4.tcp_congestion_control) echo "cubic" ;;
  *) echo "0" ;;
esac
EOF
    cat << 'EOF' > "${sandbox}/bin/mount"
#!/bin/bash
echo "tmpfs on /dev/shm type tmpfs (rw,relatime)"
EOF
    chmod +x "${sandbox}/bin/sysctl" "${sandbox}/bin/mount"

    local verify_out=""
    verify_out="$(
        PATH="${sandbox}/bin:/usr/bin:/bin"
        export PATH
        BACKUP_BASE_DIR="${sandbox}/backups"
        HOSTS_FILE="${sandbox}/hosts"
        APT_UFW_PIN_FILE="${sandbox}/99-hardening-firewall"
        FAIL2BAN_JAIL_LOCAL="${sandbox}/jail.local"
        FAIL2BAN_LOG_FILE="${sandbox}/fail2ban.log"
        TARGET_SSH_PORT=2222
        TARGET_ADMIN_USER="test-admin"
        TARGET_HOSTNAME="server.hardened.local"
        TEST_EXTERNAL_DNS_IP="8.8.8.8"
        VERIFY_DOH_ATTEMPTS=1
        ALLOW_PASSWORDLESS_SUDO="false"
        is_container_env() { return 0; }
        run_verification_suite
    )" || true

    assert_match '\[ .*WARN.* \] Kernel Pointer Restriction' "${verify_out}" \
        "Restricted kernel.kptr_restrict=1 in container emits WARN"
    assert_match '\[ .*WARN.* \] TCP Congestion Control \(BBR\)' "${verify_out}" \
        "BBR unavailable in container emits WARN instead of PASS"
    assert_match '\[ .*WARN.* \] /dev/shm Mount Security' "${verify_out}" \
        "/dev/shm unremountable in container emits WARN instead of PASS"
    assert_match '\[ .*WARN.* \] Auditd IAM Rules' "${verify_out}" \
        "auditctl unavailable in container emits WARN instead of PASS"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_verify_host_nginx_disabled() {
    echo "=== Running Verification Suite Tests with ENABLE_HOST_NGINX=false ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT
    create_hardened_mock_env "${sandbox}"

    # Sub-case A: Before external/container proxy binds ports 80/443 -> 0 failures, exit 0
    local rc_before=0
    local out_before=""
    out_before="$(ENABLE_HOST_NGINX=false MOCK_SS_MODE=no_web run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc_before=$?

    assert_equals "0" "${rc_before}" \
        "ENABLE_HOST_NGINX=false before container proxy binds 80/443 exits 0"
    assert_match 'Failed Tests    : 0' "${out_before}" \
        "ENABLE_HOST_NGINX=false before container proxy reports Failed Tests : 0"
    assert_match '\[ .*WARN.* \] HTTP Port 80 Active - .*awaiting external/container proxy' "${out_before}" \
        "Unbound port 80 emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*PASS.* \] Fail2ban Nginx Jails' "${out_before}" \
        "Disabled Nginx jails report PASS when ENABLE_HOST_NGINX=false"

    # Sub-case B: After external container proxy (docker-proxy) binds ports 80/443 -> 0 failures, exit 0
    local rc_after=0
    local out_after=""
    out_after="$(ENABLE_HOST_NGINX=false MOCK_SS_MODE=docker_proxy run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc_after=$?

    assert_equals "0" "${rc_after}" \
        "ENABLE_HOST_NGINX=false after docker-proxy binds 80/443 exits 0"
    assert_match 'Failed Tests    : 0' "${out_after}" \
        "ENABLE_HOST_NGINX=false after docker-proxy binds 80/443 reports Failed Tests : 0"
    assert_match '\[ .*PASS.* \] HTTP Port 80 Active - Port 80 is listening \(external service: docker-proxy\)' "${out_after}" \
        "Port 80 owned by docker-proxy emits PASS"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_verify_m1_to_m4_regressions() {
    echo "=== Running M1-M4 Negative Regression Verification Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT
    create_hardened_mock_env "${sandbox}"

    # M1: Concatenated /etc/hosts entry triggers FAIL
    printf '127.0.0.1 localhost\n203.0.113.10 server.hardened.local127.0.1.1 server.hardened.local server\n' > "${sandbox}/hosts"
    local rc=0
    local out=""
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Concatenated /etc/hosts entry causes verification suite to fail"
    assert_match '\[ .*FAIL.* \] /etc/hosts Integrity' "${out}" "Concatenated /etc/hosts emits FAIL"
    printf '127.0.0.1 localhost\n127.0.1.1 server.hardened.local server\n' > "${sandbox}/hosts"

    # M2a: Missing ufw binary while banaction=ufw triggers FAIL
    rc=0
    out="$(ENABLE_HOST_NGINX=false MOCK_SKIP_UFW_PATH=1 run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Missing ufw with banaction=ufw causes verification suite to fail"
    assert_match '\[ .*FAIL.* \] Fail2ban Banaction Backend' "${out}" "Missing ufw with banaction=ufw emits FAIL"

    # M2b: Active Nginx jails when ENABLE_HOST_NGINX=false triggers FAIL
    rc=0
    out="$(ENABLE_HOST_NGINX=false MOCK_NGINX_JAILS_ACTIVE=true run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Active Nginx jails when ENABLE_HOST_NGINX=false causes verification suite to fail"
    assert_match '\[ .*FAIL.* \] Fail2ban Nginx Jails' "${out}" "Active Nginx jails while disabled emits FAIL"

    # M2c: TCP DNS egress leak triggers FAIL
    rc=0
    out="$(ENABLE_HOST_NGINX=false MOCK_TCP_DNS_LEAK=true run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "TCP port 53 egress leak causes verification suite to fail"
    assert_match '\[ .*FAIL.* \] External Plaintext Port 53 TCP Block' "${out}" "TCP port 53 egress leak emits FAIL"

    # M4: fs.suid_dumpable=2 + active apport.service triggers FAIL
    rc=0
    out="$(ENABLE_HOST_NGINX=false MOCK_SUID_DUMPABLE=2 MOCK_APPORT_ACTIVE=true run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "fs.suid_dumpable=2 + active apport causes verification suite to fail"
    assert_match '\[ .*FAIL.* \] SUID Core Dump Restriction' "${out}" "fs.suid_dumpable=2 emits FAIL"
    assert_match '\[ .*FAIL.* \] Apport Crash Reporter' "${out}" "Active apport.service emits FAIL"

    # Edge-case regressions: AllowUsers hyphen prefix, UFW OpenSSH profile port 22, and single-line masked/disabled apport output
    cat << 'EOF' > "${sandbox}/bin/sshd"
#!/bin/bash
printf "permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\nport 2222\nallowusers test-admin-legacy\nallowtcpforwarding no\ngatewayports no\nx11forwarding no\nallowagentforwarding no\npermittunnel no\n"
EOF
    cat << 'EOF' > "${sandbox}/bin/ufw"
#!/bin/bash
cat << 'UFWEOF'
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
22/tcp (OpenSSH)           ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
2222/tcp                   LIMIT IN    Anywhere
UFWEOF
EOF
    cat << 'EOF' > "${sandbox}/bin/systemctl"
#!/bin/bash
if [[ "${1:-}" == "is-active" && "${3:-}" == "nginx" ]]; then exit 3; fi
if [[ "${1:-}" == "is-active" && "${3:-}" == "apport.service" ]]; then exit 3; fi
if [[ "${1:-}" == "is-enabled" && "${2:-}" == "apport.service" ]]; then
  echo "masked"
  exit 1
fi
exit 0
EOF
    chmod +x "${sandbox}/bin/sshd" "${sandbox}/bin/ufw" "${sandbox}/bin/systemctl"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Hyphenated AllowUsers mismatch and OpenSSH profile port 22 fail verification"
    assert_match '\[ .*FAIL.* \] SSH AllowUsers' "${out}" "AllowUsers test-admin-legacy does not falsely match test-admin"
    assert_match '\[ .*FAIL.* \] UFW Legacy Port 22 Closed' "${out}" "UFW '22/tcp (OpenSSH) ALLOW IN' is detected as FAIL"
    assert_match '\[ .*PASS.* \] Apport Crash Reporter - apport\.service is inactive and masked\.' "${out}" \
        "systemctl is-enabled exiting non-zero with 'masked' does not append extra 'absent' line"

    # Missing dig binary must fail DNS checks instead of emitting false PASS for blocked port 53
    local no_dig_bin="${sandbox}/bin_no_dig"
    mkdir -p "${no_dig_bin}"
    cp -a "${sandbox}/bin/." "${no_dig_bin}/"
    rm -f "${no_dig_bin}/dig"
    local no_dig_out=""
    no_dig_out="$(
        PATH="${no_dig_bin}"
        export PATH
        TARGET_SSH_PORT=2222
        TEST_EXTERNAL_DNS_IP="8.8.8.8"
        TOTAL_TESTS=0
        PASSED_TESTS=0
        WARN_TESTS=0
        FAILED_TESTS=0
        verify_doh_dns_section
    )"
    assert_match '\[ .*FAIL.* \] External Plaintext Port 53 UDP Block' "${no_dig_out}" \
        "Missing dig binary reports FAIL instead of false PASS on UDP port 53 block"
    assert_match '\[ .*FAIL.* \] External Plaintext Port 53 TCP Block' "${no_dig_out}" \
        "Missing dig binary reports FAIL instead of false PASS on TCP port 53 block"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    test_report_result_counters
    test_verify_strict_failures_on_real_host
    test_verify_container_warnings
    test_verify_host_nginx_disabled
    test_verify_m1_to_m4_regressions
    echo ""
    echo "Verification Suite Unit Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
