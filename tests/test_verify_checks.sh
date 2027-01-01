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

    # WP-02 AC-02.4: Removing --exclude (leaving only --exclude-caches or a comment) fails verification
    create_hardened_mock_env "${sandbox}"
    printf '#!/bin/bash\n# --exclude /var/lib/restic-repo\nrestic backup --exclude-caches /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Missing standalone --exclude in restic-backup.sh fails verification (AC-02.4)"
    assert_match '\[ .*FAIL.* \] Restic Self-Exclusion' "${out}" "Missing standalone --exclude emits FAIL on Restic Self-Exclusion"

    # WP-02 AC-02.4 tightened: unrelated --exclude /tmp fails when RESTIC_REPOSITORY=/var/lib/restic-repo
    printf '#!/bin/bash\nrestic backup --exclude-caches --exclude /tmp /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Unrelated --exclude /tmp fails when RESTIC_REPOSITORY=/var/lib/restic-repo"
    assert_match '\[ .*FAIL.* \] Restic Self-Exclusion' "${out}" "Unrelated --exclude /tmp emits FAIL on Restic Self-Exclusion"

    # Prefix collision (--exclude /var/lib/restic-repo-old) must also fail
    printf '#!/bin/bash\nrestic backup --exclude-caches --exclude /var/lib/restic-repo-old /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Prefix collision --exclude /var/lib/restic-repo-old fails verification"

    # Explicit --exclude with trailing slash and rendered template pattern must pass
    printf '#!/bin/bash\nrestic backup --exclude-caches --exclude="/var/lib/restic-repo/" /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "Matching --exclude with trailing slash passes verification"
    assert_match '\[ .*PASS.* \] Restic Self-Exclusion' "${out}" "Matching --exclude with trailing slash emits PASS on Restic Self-Exclusion"

    # Rendered template pattern matching RESTIC_REPOSITORY (with trailing slash) passes
    cat << 'EOF' > "${sandbox}/restic-backup.sh"
#!/bin/bash
RESTIC_REPO="/var/lib/restic-repo/"
exclude_args=(--exclude-caches)
exclude_args+=(--exclude "${normalized_repo}")
EOF
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "Rendered template pattern matching RESTIC_REPOSITORY passes verification"
    assert_match '\[ .*PASS.* \] Restic Self-Exclusion' "${out}" "Rendered template pattern emits PASS on Restic Self-Exclusion"

    # Rendered template pattern with mismatched RESTIC_REPO fails
    cat << 'EOF' > "${sandbox}/restic-backup.sh"
#!/bin/bash
RESTIC_REPO="/var/lib/other-repo"
exclude_args=(--exclude-caches)
exclude_args+=(--exclude "${normalized_repo}")
EOF
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Template RESTIC_REPO mismatch fails Restic Self-Exclusion verification"
    assert_match '\[ .*FAIL.* \] Restic Self-Exclusion' "${out}" "Template RESTIC_REPO mismatch emits FAIL on Restic Self-Exclusion"

    # Rendered template pattern with overwritten RESTIC_REPO fails
    cat << 'EOF' > "${sandbox}/restic-backup.sh"
#!/bin/bash
RESTIC_REPO="/var/lib/restic-repo"
RESTIC_REPO="/var/lib/other-repo"
exclude_args=(--exclude-caches)
exclude_args+=(--exclude "${normalized_repo}")
EOF
    chmod +x "${sandbox}/restic-backup.sh"
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=/var/lib/restic-repo run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Overwritten RESTIC_REPO fails Restic Self-Exclusion verification"
    assert_match '\[ .*FAIL.* \] Restic Self-Exclusion' "${out}" "Overwritten RESTIC_REPO emits FAIL on Restic Self-Exclusion"

    # Non-local repository reports non-local message rather than misleading local guard message
    rc=0
    out="$(ENABLE_HOST_NGINX=false RESTIC_REPOSITORY=s3:https://s3.example.invalid/bucket run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "Non-local S3 RESTIC_REPOSITORY passes Restic Self-Exclusion check"
    assert_match 'is non-local; local self-exclusion guard is not required' "${out}" "Non-local RESTIC_REPOSITORY emits accurate message"

    printf '#!/bin/bash\nrestic backup --exclude-caches --exclude /var/lib/restic-repo /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"

    # WP-07 AC-07.3: Exact AllowUsers set equality fails if unexpected extra user appears
    cat << 'EOF' > "${sandbox}/bin/sshd"
#!/bin/bash
printf "permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\nport 2222\nallowusers test-admin rogue-user\nallowtcpforwarding no\ngatewayports no\nx11forwarding no\nallowagentforwarding no\npermittunnel no\n"
EOF
    chmod +x "${sandbox}/bin/sshd"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Extra unexpected user in AllowUsers fails verification"
    assert_match '\[ .*FAIL.* \] SSH AllowUsers.*mismatch' "${out}" "AllowUsers mismatch emits accurate diagnostic"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_verify_network_modes_and_extra_ports() {
    echo "=== Running Network Verify Coverage Tests (DNS_MODE, UFW extra ports, APT pin) ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT
    create_hardened_mock_env "${sandbox}"

    # 1. DNS_MODE=system-default with working getent -> PASS + WARN (skip port 53 block)
    cat << 'EOF' > "${sandbox}/bin/getent"
#!/bin/bash
exit "${MOCK_GETENT_RC:-0}"
EOF
    chmod +x "${sandbox}/bin/getent"
    local rc=0
    local out=""
    out="$(ENABLE_HOST_NGINX=false DNS_MODE=system-default MOCK_GETENT_RC=0 run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "DNS_MODE=system-default passes when getent resolves"
    assert_match '\[ .*PASS.* \] System Default DNS Resolution' "${out}" "system-default logs PASS when getent succeeds"
    assert_match '\[ .*WARN.* \] External Plaintext Port 53 Block' "${out}" "system-default warns that port 53 check is skipped"

    # 2. DNS_MODE=system-default with failing getent -> FAIL
    rc=0
    out="$(ENABLE_HOST_NGINX=false DNS_MODE=system-default MOCK_GETENT_RC=2 run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "DNS_MODE=system-default fails when getent cannot resolve"
    assert_match '\[ .*FAIL.* \] System Default DNS Resolution' "${out}" "system-default logs FAIL when getent fails"

    # 3. UFW_EXTRA_TCP_PORTS / UFW_EXTRA_UDP_PORTS missing -> FAIL listing ports
    rc=0
    out="$(ENABLE_HOST_NGINX=false UFW_EXTRA_TCP_PORTS="8443" UFW_EXTRA_UDP_PORTS="51820" run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Missing UFW extra TCP/UDP ports fail verification"
    assert_match '8443/tcp.*51820/udp' "${out}" "Missing UFW extra ports reported in diagnostic"

    # 4. UFW_EXTRA_TCP_PORTS / UFW_EXTRA_UDP_PORTS present -> PASS
    cat << 'EOF' > "${sandbox}/bin/ufw"
#!/bin/bash
cat << 'UFWOUT'
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
80/tcp ALLOW IN Anywhere
443/tcp ALLOW IN Anywhere
2222/tcp LIMIT IN Anywhere
8443/tcp ALLOW IN Anywhere
51820/udp ALLOW IN Anywhere
UFWOUT
EOF
    chmod +x "${sandbox}/bin/ufw"
    rc=0
    out="$(ENABLE_HOST_NGINX=false UFW_EXTRA_TCP_PORTS="8443" UFW_EXTRA_UDP_PORTS="51820" run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "Present UFW extra TCP/UDP ports pass verification"

    # 5. PROTECT_UFW_APT_PIN=true missing pin file -> FAIL
    mv "${sandbox}/99-hardening-firewall" "${sandbox}/99-hardening-firewall.bak"
    rc=0
    out="$(ENABLE_HOST_NGINX=false PROTECT_UFW_APT_PIN=true run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    mv "${sandbox}/99-hardening-firewall.bak" "${sandbox}/99-hardening-firewall"
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Missing APT pin file fails verification when PROTECT_UFW_APT_PIN=true"
    assert_match '\[ .*FAIL.* \] UFW APT Pin Protection' "${out}" "Missing APT pin emits FAIL"

    # 6. Conflicting package installed -> FAIL
    cat << 'EOF' > "${sandbox}/bin/dpkg-query"
#!/bin/bash
if [[ "${3:-}" == "iptables-persistent" ]]; then
    echo "install ok installed"
    exit 0
fi
exit 1
EOF
    chmod +x "${sandbox}/bin/dpkg-query"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Installed iptables-persistent fails verification"
    assert_match '\[ .*FAIL.* \] Conflicting Firewall Packages' "${out}" "Conflicting package emits FAIL"

    # 7. Fail2ban banaction branches (nftables-multiport, iptables-multiport, missing, unsupported)
    cat << 'EOF' > "${sandbox}/bin/nft"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${sandbox}/bin/iptables"
#!/bin/bash
exit 0
EOF
    chmod +x "${sandbox}/bin/nft" "${sandbox}/bin/iptables"
    cat << 'EOF' > "${sandbox}/bin/dpkg-query"
#!/bin/bash
exit 1
EOF
    printf 'banaction = nftables-multiport\n' > "${sandbox}/jail.local"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "banaction=nftables-multiport passes when nft is available"
    assert_match 'banaction=nftables-multiport and nft binary is available' "${out}" "nftables-multiport PASS logged"

    printf 'banaction = iptables-multiport\n' > "${sandbox}/jail.local"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "0" "${rc}" "banaction=iptables-multiport passes when iptables is available"
    assert_match 'banaction=iptables-multiport and iptables binary is available' "${out}" "iptables-multiport PASS logged"

    printf 'banaction = bogus\n' > "${sandbox}/jail.local"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Unsupported banaction fails verification"
    assert_match "Unsupported banaction 'bogus'" "${out}" "Unsupported banaction FAIL logged"

    : > "${sandbox}/jail.local"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Missing banaction directive fails verification"
    assert_match 'Missing banaction directive' "${out}" "Missing banaction FAIL logged"

    printf 'banaction = ufw\n' > "${sandbox}/jail.local"
    printf '2027-01-01 ERROR ufw: not found\n' > "${sandbox}/fail2ban.log"
    rc=0
    out="$(ENABLE_HOST_NGINX=false run_mocked_suite "${sandbox}" "${REPO_ROOT}")" || rc=$?
    assert_equals "${EXIT_ERR_SECURITY}" "${rc}" "Fail2ban action error in log fails verification"
    assert_match '\[ .*FAIL.* \] Fail2ban Action Errors' "${out}" "Fail2ban action error FAIL logged"
    rm -f "${sandbox}/fail2ban.log"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    test_report_result_counters
    test_verify_strict_failures_on_real_host
    test_verify_container_warnings
    test_verify_host_nginx_disabled
    test_verify_m1_to_m4_regressions
    test_verify_network_modes_and_extra_ports
    echo ""
    echo "Verification Suite Unit Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
