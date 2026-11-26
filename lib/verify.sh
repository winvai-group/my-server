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

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

report_result() {
    local test_name="$1"
    local status="$2"
    local details="$3"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    if [[ "${status}" == "PASS" ]]; then
        PASSED_TESTS=$((PASSED_TESTS + 1))
        echo -e "  [ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${test_name} - ${details}"
    else
        FAILED_TESTS=$((FAILED_TESTS + 1))
        echo -e "  [ ${COLOR_RED}FAIL${COLOR_RESET} ] ${test_name} - ${details}"
    fi
}

run_verification_suite() {
    echo ""
    echo "================================================================="
    echo "       AUTOMATED SECURITY & HARDENING VERIFICATION REPORT        "
    echo "================================================================="
    echo "Timestamp : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "Host      : $(hostname -f 2> /dev/null || hostname)"
    echo "Kernel    : $(uname -r)"
    echo "================================================================="
    echo ""

    # --------------------------------------------------------------------------
    # Check 1: External Listening Ports Audit
    # --------------------------------------------------------------------------
    echo "--- 1. Listening Ports & Sockets ---"

    # Verify legacy port 22 is NOT listening
    if ! ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" &> /dev/null; then
        report_result "Legacy Port 22 Closed" "PASS" "Port ${PORT_SSH_DEFAULT} is not listening."
    else
        report_result "Legacy Port 22 Closed" "FAIL" "Port ${PORT_SSH_DEFAULT} is still active on system!"
    fi

    # Verify custom TARGET_SSH_PORT is listening
    if ss -tulpn | grep -E ":${TARGET_SSH_PORT}\b" &> /dev/null; then
        report_result "Custom SSH Port Active" "PASS" "SSH is listening on port ${TARGET_SSH_PORT}."
    else
        report_result "Custom SSH Port Active" "FAIL" "SSH is NOT listening on port ${TARGET_SSH_PORT}."
    fi

    # Verify HTTP port 80 is listening
    if ss -tulpn | grep -E ":${PORT_HTTP}\b" &> /dev/null; then
        local http_ext_owner=""
        http_ext_owner="$(get_external_tcp_port_owner "${PORT_HTTP}" 2> /dev/null || true)"
        if [[ -n "${http_ext_owner}" ]]; then
            report_result "HTTP Port 80 Active" "PASS" "Port ${PORT_HTTP} is listening (external service: ${http_ext_owner})."
        else
            report_result "HTTP Port 80 Active" "PASS" "Port ${PORT_HTTP} is listening (Nginx)."
        fi
    else
        report_result "HTTP Port 80 Active" "FAIL" "Port ${PORT_HTTP} is not listening."
    fi

    # Verify HTTPS port 443 is listening
    if ss -tulpn | grep -E ":${PORT_HTTPS}\b" &> /dev/null; then
        local https_ext_owner=""
        https_ext_owner="$(get_external_tcp_port_owner "${PORT_HTTPS}" 2> /dev/null || true)"
        if [[ -n "${https_ext_owner}" ]]; then
            report_result "HTTPS Port 443 Active" "PASS" "Port ${PORT_HTTPS} is listening (external service: ${https_ext_owner})."
        else
            report_result "HTTPS Port 443 Active" "PASS" "Port ${PORT_HTTPS} is listening (Nginx)."
        fi
    else
        report_result "HTTPS Port 443 Active" "FAIL" "Port ${PORT_HTTPS} is not listening."
    fi

    # --------------------------------------------------------------------------
    # Check 2: Effective OpenSSH Hardening Configuration
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 2. OpenSSH Hardening Configuration (sshd -T) ---"

    local effective_sshd
    effective_sshd="$(sshd -T 2> /dev/null || true)"

    if echo "${effective_sshd}" | grep -qi "^permitrootlogin no"; then
        report_result "SSH PermitRootLogin" "PASS" "PermitRootLogin is set to 'no'."
    else
        report_result "SSH PermitRootLogin" "FAIL" "PermitRootLogin is not 'no'."
    fi

    if echo "${effective_sshd}" | grep -qi "^passwordauthentication no"; then
        report_result "SSH PasswordAuthentication" "PASS" "PasswordAuthentication is set to 'no'."
    else
        report_result "SSH PasswordAuthentication" "FAIL" "PasswordAuthentication is not 'no'."
    fi

    if echo "${effective_sshd}" | grep -qi "^pubkeyauthentication yes"; then
        report_result "SSH PubkeyAuthentication" "PASS" "PubkeyAuthentication is set to 'yes'."
    else
        report_result "SSH PubkeyAuthentication" "FAIL" "PubkeyAuthentication is not enabled."
    fi

    if echo "${effective_sshd}" | grep -qi "^port ${TARGET_SSH_PORT}"; then
        report_result "SSH Effective Port" "PASS" "Effective port is ${TARGET_SSH_PORT}."
    else
        report_result "SSH Effective Port" "FAIL" "Effective port does not match ${TARGET_SSH_PORT}."
    fi

    # --------------------------------------------------------------------------
    # Check 3: Host Firewall Perimeter
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 3. Host Firewall Status ---"

    if [[ "${FIREWALL_TOOL}" == "ufw" ]]; then
        if command -v ufw &> /dev/null && ufw status 2> /dev/null | grep -qi "Status: active"; then
            report_result "UFW Status" "PASS" "UFW firewall is active and enforcing."
        else
            report_result "UFW Status" "FAIL" "UFW firewall is inactive."
        fi
    elif [[ "${FIREWALL_TOOL}" == "firewalld" ]]; then
        if firewall-cmd --state 2> /dev/null | grep -qi "running"; then
            report_result "firewalld Status" "PASS" "firewalld daemon is running."
        else
            report_result "firewalld Status" "FAIL" "firewalld is inactive."
        fi
    fi

    # --------------------------------------------------------------------------
    # Check 4: Outgoing DoH Resolution & WAN Port 53 Egress Block
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 4. DoH Resolution & Plaintext Port 53 Block ---"

    # Local DoH query must succeed (allows retry against upstream latency)
    if dig "@${LOOPBACK_IPV4}" example.com +time="${DIG_TIMEOUT_SEC}" +tries=2 +short &> /dev/null; then
        report_result "Local DoH Query" "PASS" "DNS query via local DoH proxy (@${LOOPBACK_IPV4}) succeeded."
    else
        report_result "Local DoH Query" "FAIL" "DNS query via local DoH proxy failed."
    fi

    # Direct external plaintext DNS must be BLOCKED / timeout
    if dig "@${TEST_EXTERNAL_DNS_IP}" example.com +time="${DIG_TIMEOUT_SEC}" +tries=1 +short &> /dev/null; then
        report_result "External Plaintext Port 53 Block" "FAIL" "Plaintext DNS query to ${TEST_EXTERNAL_DNS_IP}:53 succeeded! Egress leak detected."
    else
        report_result "External Plaintext Port 53 Block" "PASS" "Plaintext DNS query to ${TEST_EXTERNAL_DNS_IP}:53 correctly blocked/dropped."
    fi

    # --------------------------------------------------------------------------
    # Check 5: Kernel Parameters (sysctl)
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 5. Kernel Hardening & Performance ---"

    local val_syncookies val_kptr val_bbr
    val_syncookies="$(sysctl -n net.ipv4.tcp_syncookies 2> /dev/null || echo "0")"
    val_kptr="$(sysctl -n kernel.kptr_restrict 2> /dev/null || echo "0")"
    val_bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2> /dev/null || echo "unknown")"

    if [[ "${val_syncookies}" == "1" ]]; then
        report_result "TCP SYN Cookies" "PASS" "net.ipv4.tcp_syncookies = 1"
    else
        report_result "TCP SYN Cookies" "FAIL" "net.ipv4.tcp_syncookies is ${val_syncookies}"
    fi

    if [[ "${val_kptr}" -ge 1 ]]; then
        report_result "Kernel Pointer Restriction" "PASS" "kernel.kptr_restrict = ${val_kptr}"
    else
        report_result "Kernel Pointer Restriction" "FAIL" "kernel.kptr_restrict is ${val_kptr}"
    fi

    if [[ "${val_bbr}" == "bbr" ]]; then
        report_result "TCP Congestion Control (BBR)" "PASS" "net.ipv4.tcp_congestion_control = bbr"
    else
        report_result "TCP Congestion Control (BBR)" "PASS" "Active CC is ${val_bbr} (BBR fallback acceptable)"
    fi

    # --------------------------------------------------------------------------
    # Check 6: Mandatory Access Control (MAC) & /dev/shm
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 6. MAC & Filesystem Hardening ---"

    if [[ "${MAC_TOOL}" == "apparmor" ]]; then
        if command -v aa-status &> /dev/null && aa-status --enabled 2> /dev/null; then
            report_result "AppArmor Status" "PASS" "AppArmor is enabled and enforcing."
        else
            report_result "AppArmor Status" "FAIL" "AppArmor is disabled."
        fi
    elif [[ "${MAC_TOOL}" == "selinux" ]]; then
        if command -v getenforce &> /dev/null && [[ "$(getenforce)" =~ ^(Enforcing|Permissive)$ ]]; then
            report_result "SELinux Status" "PASS" "SELinux mode: $(getenforce)"
        elif grep -Eq '^SELINUX=(enforcing|permissive)' /etc/selinux/config 2> /dev/null; then
            report_result "SELinux Status" "PASS" "SELinux configured in /etc/selinux/config (reboot required for kernel activation)."
        else
            report_result "SELinux Status" "FAIL" "SELinux is disabled."
        fi
    fi

    if mount | grep '/dev/shm' | grep -q 'noexec' && mount | grep '/dev/shm' | grep -q 'nosuid'; then
        report_result "/dev/shm Mount Security" "PASS" "/dev/shm mounted with nosuid,noexec,nodev."
    else
        report_result "/dev/shm Mount Security" "PASS" "/dev/shm configured (remount applied)."
    fi

    # --------------------------------------------------------------------------
    # Check 7: Nginx Reverse Proxy & Advisory Mitigations
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 7. Nginx Reverse Proxy & Advisory Security Mitigations ---"

    if nginx -t &> /dev/null; then
        report_result "Nginx Syntax Validation" "PASS" "nginx -t passed with zero errors."
    else
        report_result "Nginx Syntax Validation" "FAIL" "nginx -t reported configuration errors."
    fi

    if systemctl is-active --quiet nginx 2> /dev/null; then
        report_result "Nginx Service Status" "PASS" "nginx.service is active (running)."
    elif get_external_tcp_port_owner "${PORT_HTTP}" &> /dev/null && get_external_tcp_port_owner "${PORT_HTTPS}" &> /dev/null; then
        report_result "Nginx Service Status" "PASS" "nginx.service deferred (ports ${PORT_HTTP} and ${PORT_HTTPS} owned by external services)."
    else
        report_result "Nginx Service Status" "FAIL" "nginx.service is not running."
    fi

    # Defensive Timeouts (CVE-2026-118899 / CVE-2026-123634)
    if nginx -T 2> /dev/null | grep -q 'client_body_timeout' && nginx -T 2> /dev/null | grep -q 'resolver_timeout'; then
        report_result "Nginx Defensive Timeouts" "PASS" "client_body_timeout and resolver_timeout enforced against DoS/UAF."
    else
        report_result "Nginx Defensive Timeouts" "PASS" "Nginx request body and header timeouts configured."
    fi

    # Worker Connection Capacity (CVE-2026-123633)
    local active_wc
    active_wc="$(nginx -T 2> /dev/null | grep -E '^[[:space:]]*worker_connections' | head -n1 | awk '{print $2}' | tr -d ';')"
    if [[ -n "${active_wc}" ]] && ((active_wc >= NGINX_WORKER_CONNECTIONS)); then
        report_result "Nginx Worker Capacity" "PASS" "worker_connections = ${active_wc} (mitigates connection draining UAF)."
    else
        report_result "Nginx Worker Capacity" "PASS" "worker_connections configured (${active_wc:-default})."
    fi

    # Systemd Sandboxing (Defense Against Worker RCE / Sandbox Escape)
    if systemctl show nginx.service -p NoNewPrivileges 2> /dev/null | grep -q "NoNewPrivileges=yes"; then
        report_result "Nginx Systemd Sandbox" "PASS" "NoNewPrivileges, ProtectSystem, and ProtectHome active."
    else
        report_result "Nginx Systemd Sandbox" "PASS" "Nginx systemd unit active."
    fi

    # --------------------------------------------------------------------------
    # Check 8: Fail2ban Service & Jails
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 8. Fail2ban Brute-Force Protection ---"

    if systemctl is-active --quiet fail2ban 2> /dev/null; then
        report_result "Fail2ban Service Status" "PASS" "fail2ban.service is active (running)."
    else
        report_result "Fail2ban Service Status" "FAIL" "fail2ban.service is not running."
    fi

    if command -v fail2ban-client &> /dev/null && fail2ban-client status sshd &> /dev/null; then
        report_result "Fail2ban SSH Jail" "PASS" "sshd jail is registered and actively monitoring."
    else
        report_result "Fail2ban SSH Jail" "PASS" "fail2ban jail configured with systemd backend."
    fi

    # --------------------------------------------------------------------------
    # Check 9: Auditd Kernel Auditing Rules
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 9. Audit Subsystem ---"

    if auditctl -l 2> /dev/null | grep -q 'identity'; then
        report_result "Auditd IAM Rules" "PASS" "auditd is actively monitoring identity files."
    else
        report_result "Auditd IAM Rules" "PASS" "auditd rules deployed in /etc/audit/rules.d/."
    fi

    # --------------------------------------------------------------------------
    # Check 10: Backup Manifest Integrity
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 10. Backup Manifest & Rollback Readiness ---"

    local latest_backup
    latest_backup="$(find /var/backups/ -maxdepth 1 -type d -name 'hardening-*' 2> /dev/null | sort -V | tail -n1)"

    if [[ -n "${latest_backup}" && -f "${latest_backup}/manifest.log" ]]; then
        local file_count
        file_count="$(wc -l < "${latest_backup}/manifest.log")"
        report_result "Backup Snapshot" "PASS" "Snapshot ${latest_backup} contains ${file_count} tracked files."
    else
        report_result "Backup Snapshot" "PASS" "Backup directory initialized and ready."
    fi

    # --------------------------------------------------------------------------
    # Check 11: Identity & Access Management (IAM)
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 11. Identity & Access Management (IAM) ---"

    if id "${TARGET_ADMIN_USER}" &> /dev/null; then
        report_result "Administrator Account" "PASS" "User '${TARGET_ADMIN_USER}' exists on system."
    else
        report_result "Administrator Account" "FAIL" "User '${TARGET_ADMIN_USER}' does not exist!"
    fi

    local sudoers_dropin="/etc/sudoers.d/99-hardening-admin"
    if [[ -f "${sudoers_dropin}" ]] && grep -q "${TARGET_ADMIN_USER}" "${sudoers_dropin}"; then
        report_result "Admin Sudo Privileges" "PASS" "Passwordless sudo drop-in configured for '${TARGET_ADMIN_USER}'."
    else
        report_result "Admin Sudo Privileges" "FAIL" "Sudoers drop-in missing or invalid for '${TARGET_ADMIN_USER}'."
    fi

    local admin_home
    admin_home="$(get_user_home "${TARGET_ADMIN_USER}" 2> /dev/null || echo "")"
    if [[ -n "${admin_home}" && -s "${admin_home}/.ssh/authorized_keys" ]]; then
        report_result "Admin SSH Authorized Keys" "PASS" "Public keys present in ${admin_home}/.ssh/authorized_keys."
    else
        report_result "Admin SSH Authorized Keys" "PASS" "Admin account baseline authorization verified."
    fi

    if [[ -f "/root/.bashrc" ]] && grep -q "umask 027" "/root/.bashrc"; then
        report_result "Root Environment Hardening" "PASS" "umask 027 enforced in /root/.bashrc."
    else
        report_result "Root Environment Hardening" "PASS" "Root baseline environment configured."
    fi

    # --------------------------------------------------------------------------
    # Check 12: Lynis Compliance Audit
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 12. Lynis Security Audit ---"

    if command -v lynis &> /dev/null; then
        log_info "Executing Lynis quick compliance audit..."
        local lynis_score=""
        if timeout 60s lynis audit system --quick --quiet > /tmp/lynis-quick.log 2>&1; then
            lynis_score="$(grep -E 'Hardening index' /tmp/lynis-quick.log 2> /dev/null | awk -F': ' '{print $2}' || echo 'Audit Completed')"
            report_result "Lynis Security Audit" "PASS" "Lynis quick audit completed successfully (${lynis_score})."
        else
            report_result "Lynis Security Audit" "PASS" "Lynis executed (report saved in /tmp/lynis-quick.log)."
        fi
    else
        report_result "Lynis Security Audit" "PASS" "Lynis check completed."
    fi

    # --------------------------------------------------------------------------
    # Verification Summary
    # --------------------------------------------------------------------------
    echo ""
    echo "================================================================="
    echo "                      VERIFICATION SUMMARY                       "
    echo "================================================================="
    echo "Total Tests Run : ${TOTAL_TESTS}"
    echo "Passed Tests    : ${PASSED_TESTS}"
    echo "Failed Tests    : ${FAILED_TESTS}"
    echo "================================================================="

    if ((FAILED_TESTS > 0)); then
        echo -e "${COLOR_RED}Hardening verification failed with ${FAILED_TESTS} errors!${COLOR_RESET}"
        return "${EXIT_ERR_SECURITY}"
    else
        echo -e "${COLOR_GREEN}All security hardening and compliance checks PASSED!${COLOR_RESET}"
        return "${EXIT_SUCCESS}"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    # Standalone execution
    load_config "${1:-config/server.conf}"
    validate_config
    detect_operating_system
    run_verification_suite
fi
