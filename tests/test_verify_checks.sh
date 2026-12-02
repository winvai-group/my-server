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
        TARGET_SSH_PORT=2222
        TARGET_ADMIN_USER="nonexistent-test-admin"
        TEST_EXTERNAL_DNS_IP="8.8.8.8"
        ALLOW_PASSWORDLESS_SUDO="false"
        is_container_env() { return 1; }
        run_verification_suite
    )" || verify_rc=$?

    assert_equals "${EXIT_ERR_SECURITY}" "${verify_rc}" \
        "run_verification_suite returns EXIT_ERR_SECURITY (${EXIT_ERR_SECURITY}) when critical checks fail"
    assert_match '\[ .*FAIL.* \] /dev/shm Mount Security' "${verify_out}" \
        "/dev/shm without nosuid,noexec,nodev returns FAIL on real host"
    assert_match '\[ .*FAIL.* \] Nginx Defensive Timeouts' "${verify_out}" \
        "Missing Nginx timeouts returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Nginx Worker Capacity' "${verify_out}" \
        "Low Nginx worker_connections returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Nginx Systemd Sandbox' "${verify_out}" \
        "Missing Nginx NoNewPrivileges returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Fail2ban SSH Jail' "${verify_out}" \
        "Inactive fail2ban sshd jail returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Auditd IAM Rules' "${verify_out}" \
        "Missing auditctl identity rules returns FAIL on real host"
    assert_match '\[ .*FAIL.* \] Backup Snapshot' "${verify_out}" \
        "Missing backup snapshot manifest returns FAIL instead of false PASS"
    assert_match '\[ .*FAIL.* \] Admin SSH Authorized Keys' "${verify_out}" \
        "Missing/invalid admin authorized_keys returns FAIL instead of false PASS"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_verify_container_warnings() {
    echo "=== Running Container WARN Behavior Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}" "${sandbox}/backups/hardening-20261201-000000.001"
    echo "2026-12-01 00:00:00.001|abc|600|root:root|/etc/hosts" > "${sandbox}/backups/hardening-20261201-000000.001/manifest.log"

    cat << 'EOF' > "${mock_bin}/ss"
#!/bin/bash
printf "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:80 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n"
EOF
    cat << 'EOF' > "${mock_bin}/sshd"
#!/bin/bash
printf "permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\nport 2222\n"
EOF
    cat << 'EOF' > "${mock_bin}/ufw"
#!/bin/bash
echo "Status: active"
EOF
    cat << 'EOF' > "${mock_bin}/dig"
#!/bin/bash
if [[ "${1:-}" == "@127.0.0.1" ]]; then exit 0; fi
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/sysctl"
#!/bin/bash
case "${2:-}" in
  net.ipv4.tcp_syncookies|kernel.kptr_restrict) echo "1" ;;
  net.ipv4.tcp_congestion_control) echo "cubic" ;;
  *) echo "0" ;;
esac
EOF
    cat << 'EOF' > "${mock_bin}/aa-status"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/mount"
#!/bin/bash
echo "tmpfs on /dev/shm type tmpfs (rw,relatime)"
EOF
    cat << 'EOF' > "${mock_bin}/nginx"
#!/bin/bash
if [[ "${1:-}" == "-t" ]]; then exit 0; fi
if [[ "${1:-}" == "-T" ]]; then
  printf "worker_connections 4096;\nclient_body_timeout 10s;\nclient_header_timeout 10s;\nsend_timeout 10s;\nresolver_timeout 5s;\n"
  exit 0
fi
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/systemctl"
#!/bin/bash
if [[ "${1:-}" == "show" ]]; then echo "NoNewPrivileges=yes"; exit 0; fi
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/fail2ban-client"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/auditctl"
#!/bin/bash
exit 0
EOF
    chmod +x "${mock_bin}"/*

    local verify_out=""
    verify_out="$(
        PATH="${mock_bin}:/usr/bin:/bin"
        export PATH
        BACKUP_BASE_DIR="${sandbox}/backups"
        TARGET_SSH_PORT=2222
        TARGET_ADMIN_USER="nonexistent-test-admin"
        TEST_EXTERNAL_DNS_IP="8.8.8.8"
        ALLOW_PASSWORDLESS_SUDO="false"
        is_container_env() { return 0; }
        run_verification_suite
    )" || true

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

    local mock_bin="${sandbox}/bin"
    local mock_admin_home="${sandbox}/admin-home"
    mkdir -p "${mock_bin}" "${sandbox}/backups/hardening-20261201-000000.001" "${mock_admin_home}/.ssh"
    echo "2026-12-01 00:00:00.001|abc|600|root:root|/etc/hosts" > "${sandbox}/backups/hardening-20261201-000000.001/manifest.log"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${mock_admin_home}/.ssh/authorized_keys"

    local restic_script="${sandbox}/restic-backup.sh"
    printf '#!/bin/bash\nexit 0\n' > "${restic_script}"
    chmod +x "${restic_script}"

    local sudoers_file="${sandbox}/99-hardening-admin"
    echo "test-admin ALL=(ALL) ALL" > "${sudoers_file}"

    local root_bashrc="${sandbox}/root.bashrc"
    echo "umask 027" > "${root_bashrc}"

    cat << 'EOF' > "${mock_bin}/ss"
#!/bin/bash
if [[ "${MOCK_SS_MODE:-no_web}" == "docker_proxy" ]]; then
  printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n' "${TARGET_SSH_PORT:-2222}"
  printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:* users:(("docker-proxy",pid=200,fd=4))\n' "${PORT_HTTP:-80}"
  printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:* users:(("docker-proxy",pid=201,fd=4))\n' "${PORT_HTTPS:-443}"
else
  printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n' "${TARGET_SSH_PORT:-2222}"
fi
EOF
    cat << 'EOF' > "${mock_bin}/sshd"
#!/bin/bash
printf "permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\nport %s\n" "${TARGET_SSH_PORT:-2222}"
EOF
    cat << 'EOF' > "${mock_bin}/ufw"
#!/bin/bash
echo "Status: active"
EOF
    cat << 'EOF' > "${mock_bin}/dig"
#!/bin/bash
if [[ "${1:-}" == "@${LOOPBACK_IPV4:-127.0.0.1}" ]]; then exit 0; fi
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/sysctl"
#!/bin/bash
case "${2:-}" in
  net.ipv4.tcp_syncookies|kernel.kptr_restrict) echo "1" ;;
  net.ipv4.tcp_congestion_control) echo "bbr" ;;
  *) echo "0" ;;
esac
EOF
    cat << 'EOF' > "${mock_bin}/aa-status"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/mount"
#!/bin/bash
echo "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,noexec,relatime)"
EOF
    cat << 'EOF' > "${mock_bin}/nginx"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/systemctl"
#!/bin/bash
if [[ "${1:-}" == "is-active" && "${3:-}" == "nginx" ]]; then exit 3; fi
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/fail2ban-client"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/auditctl"
#!/bin/bash
echo "-w /etc/passwd -p wa -k identity"
EOF
    cat << 'EOF' > "${mock_bin}/id"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/ssh-keygen"
#!/bin/bash
echo "256 SHA256:mock user@test (ED25519)"
EOF
    cat << 'EOF' > "${mock_bin}/lynis"
#!/bin/bash
echo "  Hardening index : 80 [################    ]"
EOF
    chmod +x "${mock_bin}"/*

    # Sub-case A: Before external/container proxy binds ports 80/443 -> 0 failures, exit 0
    local rc_before=0
    local out_before=""
    out_before="$(
        PATH="${mock_bin}:/usr/bin:/bin"
        export PATH
        MOCK_SS_MODE="no_web"
        export MOCK_SS_MODE
        ENABLE_HOST_NGINX="false"
        BACKUP_BASE_DIR="${sandbox}/backups"
        RESTIC_BACKUP_SCRIPT="${restic_script}"
        SUDOERS_DROPIN_FILE="${sudoers_file}"
        ROOT_BASHRC_FILE="${root_bashrc}"
        TARGET_SSH_PORT=2222
        export TARGET_SSH_PORT PORT_HTTP PORT_HTTPS LOOPBACK_IPV4
        TARGET_ADMIN_USER="test-admin"
        TEST_EXTERNAL_DNS_IP="${DEFAULT_TEST_EXTERNAL_DNS_IP}"
        ALLOW_PASSWORDLESS_SUDO="false"
        get_user_home() { echo "${mock_admin_home}"; }
        is_container_env() { return 1; }
        run_verification_suite
    )" || rc_before=$?

    assert_equals "0" "${rc_before}" \
        "ENABLE_HOST_NGINX=false before container proxy binds 80/443 exits 0"
    assert_match 'Failed Tests    : 0' "${out_before}" \
        "ENABLE_HOST_NGINX=false before container proxy reports Failed Tests : 0"
    assert_match '\[ .*WARN.* \] HTTP Port 80 Active - .*awaiting external/container proxy' "${out_before}" \
        "Unbound port 80 emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*WARN.* \] HTTPS Port 443 Active - .*awaiting external/container proxy' "${out_before}" \
        "Unbound port 443 emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*PASS.* \] Nginx Service Status - nginx\.service disabled by configuration \(ENABLE_HOST_NGINX=false\)' "${out_before}" \
        "Nginx Service Status emits PASS when disabled via ENABLE_HOST_NGINX=false"
    assert_match '\[ .*WARN.* \] Nginx Syntax Validation' "${out_before}" \
        "Nginx Syntax Validation emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*WARN.* \] Nginx Defensive Timeouts' "${out_before}" \
        "Nginx Defensive Timeouts emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*WARN.* \] Nginx Worker Capacity' "${out_before}" \
        "Nginx Worker Capacity emits WARN when ENABLE_HOST_NGINX=false"
    assert_match '\[ .*WARN.* \] Nginx Systemd Sandbox' "${out_before}" \
        "Nginx Systemd Sandbox emits WARN when ENABLE_HOST_NGINX=false"

    # Sub-case B: After external container proxy (docker-proxy) binds ports 80/443 -> 0 failures, exit 0
    local rc_after=0
    local out_after=""
    out_after="$(
        PATH="${mock_bin}:/usr/bin:/bin"
        export PATH
        MOCK_SS_MODE="docker_proxy"
        export MOCK_SS_MODE
        ENABLE_HOST_NGINX="false"
        BACKUP_BASE_DIR="${sandbox}/backups"
        RESTIC_BACKUP_SCRIPT="${restic_script}"
        SUDOERS_DROPIN_FILE="${sudoers_file}"
        ROOT_BASHRC_FILE="${root_bashrc}"
        TARGET_SSH_PORT=2222
        export TARGET_SSH_PORT PORT_HTTP PORT_HTTPS LOOPBACK_IPV4
        TARGET_ADMIN_USER="test-admin"
        TEST_EXTERNAL_DNS_IP="${DEFAULT_TEST_EXTERNAL_DNS_IP}"
        ALLOW_PASSWORDLESS_SUDO="false"
        get_user_home() { echo "${mock_admin_home}"; }
        is_container_env() { return 1; }
        run_verification_suite
    )" || rc_after=$?

    assert_equals "0" "${rc_after}" \
        "ENABLE_HOST_NGINX=false after docker-proxy binds 80/443 exits 0"
    assert_match 'Failed Tests    : 0' "${out_after}" \
        "ENABLE_HOST_NGINX=false after docker-proxy binds 80/443 reports Failed Tests : 0"
    assert_match '\[ .*PASS.* \] HTTP Port 80 Active - Port 80 is listening \(external service: docker-proxy\)' "${out_after}" \
        "Port 80 owned by docker-proxy emits PASS"
    assert_match '\[ .*PASS.* \] HTTPS Port 443 Active - Port 443 is listening \(external service: docker-proxy\)' "${out_after}" \
        "Port 443 owned by docker-proxy emits PASS"
    assert_match '\[ .*PASS.* \] Nginx Service Status - nginx\.service disabled by configuration \(ENABLE_HOST_NGINX=false\)' "${out_after}" \
        "Nginx Service Status emits PASS with docker-proxy active"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    test_report_result_counters
    test_verify_strict_failures_on_real_host
    test_verify_container_warnings
    test_verify_host_nginx_disabled
    echo ""
    echo "Verification Suite Unit Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
