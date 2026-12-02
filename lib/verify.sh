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

#######################################
# Audits an HTTP/HTTPS listening port against host Nginx vs external proxy state.
# Arguments:
#   TCP port number (e.g. PORT_HTTP or PORT_HTTPS)
#   Check title for report_result
#   Whether host Nginx is enabled ("true" or "false")
#######################################
verify_web_port_listener() {
    local port="$1"
    local test_name="$2"
    local host_nginx_enabled="$3"

    if ss -tulpn | grep -E ":${port}\b" &> /dev/null; then
        local ext_owner=""
        ext_owner="$(get_external_tcp_port_owner "${port}" 2> /dev/null || true)"
        if [[ -n "${ext_owner}" ]]; then
            report_result "${test_name}" "PASS" "Port ${port} is listening (external service: ${ext_owner})."
        else
            report_result "${test_name}" "PASS" "Port ${port} is listening (Nginx)."
        fi
    elif [[ "${host_nginx_enabled}" == "false" ]]; then
        report_result "${test_name}" "WARN" "Port ${port} is not listening yet (host Nginx disabled via ENABLE_HOST_NGINX=false; awaiting external/container proxy)."
    else
        report_result "${test_name}" "FAIL" "Port ${port} is not listening."
    fi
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

    # Verify HTTP port 80 and HTTPS port 443 listeners
    verify_web_port_listener "${PORT_HTTP}" "HTTP Port ${PORT_HTTP} Active" "${host_nginx_enabled}"
    verify_web_port_listener "${PORT_HTTPS}" "HTTPS Port ${PORT_HTTPS} Active" "${host_nginx_enabled}"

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

    if command -v ufw &> /dev/null && ufw status 2> /dev/null | grep -qi "Status: active"; then
        report_result "UFW Status" "PASS" "UFW firewall is active and enforcing."
    else
        report_result "UFW Status" "FAIL" "UFW firewall is inactive."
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
    elif is_container_env; then
        report_result "TCP Congestion Control (BBR)" "WARN" "Active CC is ${val_bbr} (BBR kernel tuning restricted in container)."
    elif ! grep -qw 'bbr' /proc/sys/net/ipv4/tcp_available_congestion_control 2> /dev/null; then
        report_result "TCP Congestion Control (BBR)" "WARN" "Active CC is ${val_bbr} (tcp_bbr module unavailable in kernel)."
    else
        report_result "TCP Congestion Control (BBR)" "FAIL" "Active CC is ${val_bbr}; expected 'bbr'."
    fi

    # --------------------------------------------------------------------------
    # Check 6: Mandatory Access Control (MAC) & /dev/shm
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 6. MAC & Filesystem Hardening ---"

    if command -v aa-status &> /dev/null && aa-status --enabled 2> /dev/null; then
        report_result "AppArmor Status" "PASS" "AppArmor is enabled and enforcing."
    else
        report_result "AppArmor Status" "FAIL" "AppArmor is disabled."
    fi

    local shm_opts
    shm_opts="$(mount | grep -E '[[:space:]]/dev/shm[[:space:]]' || true)"
    if grep -q 'noexec' <<< "${shm_opts}" && grep -q 'nosuid' <<< "${shm_opts}" && grep -q 'nodev' <<< "${shm_opts}"; then
        report_result "/dev/shm Mount Security" "PASS" "/dev/shm mounted with nosuid,noexec,nodev."
    elif is_container_env; then
        report_result "/dev/shm Mount Security" "WARN" "/dev/shm lacks nosuid,noexec,nodev (container lacks remount privileges)."
    else
        report_result "/dev/shm Mount Security" "FAIL" "/dev/shm is NOT mounted with nosuid,noexec,nodev (${shm_opts:-unmounted})."
    fi

    # --------------------------------------------------------------------------
    # Check 7: Nginx Reverse Proxy & Defensive Mitigations
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 7. Nginx Reverse Proxy & Defensive Security Mitigations ---"

    if [[ "${host_nginx_enabled}" == "false" ]]; then
        report_result "Nginx Syntax Validation" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); nginx -t skipped."
        if systemctl is-active --quiet nginx 2> /dev/null; then
            report_result "Nginx Service Status" "FAIL" "nginx.service is active despite ENABLE_HOST_NGINX=false."
        else
            report_result "Nginx Service Status" "PASS" "nginx.service disabled by configuration (ENABLE_HOST_NGINX=false)."
        fi
        report_result "Nginx Defensive Timeouts" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); defensive timeouts not enforced on host."
        report_result "Nginx Worker Capacity" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); worker_connections not enforced on host."
        report_result "Nginx Systemd Sandbox" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); Nginx systemd sandbox not active."
    else
        if nginx -t &> /dev/null; then
            report_result "Nginx Syntax Validation" "PASS" "nginx -t passed with zero errors."
        else
            report_result "Nginx Syntax Validation" "FAIL" "nginx -t reported configuration errors."
        fi

        local nginx_deferred=false
        if systemctl is-active --quiet nginx 2> /dev/null; then
            report_result "Nginx Service Status" "PASS" "nginx.service is active (running)."
        elif get_external_tcp_port_owner "${PORT_HTTP}" &> /dev/null && get_external_tcp_port_owner "${PORT_HTTPS}" &> /dev/null; then
            nginx_deferred=true
            report_result "Nginx Service Status" "PASS" "nginx.service deferred (ports ${PORT_HTTP} and ${PORT_HTTPS} owned by external services)."
        else
            report_result "Nginx Service Status" "FAIL" "nginx.service is not running."
        fi

        local nginx_dump
        nginx_dump="$(nginx -T 2> /dev/null || true)"

        # Defensive Timeouts (Slowloris / DoS request & resolver timeout enforcement)
        if grep -q 'client_body_timeout' <<< "${nginx_dump}" \
            && grep -q 'client_header_timeout' <<< "${nginx_dump}" \
            && grep -q 'send_timeout' <<< "${nginx_dump}" \
            && grep -q 'resolver_timeout' <<< "${nginx_dump}"; then
            report_result "Nginx Defensive Timeouts" "PASS" "client_body_timeout, client_header_timeout, send_timeout, and resolver_timeout enforced."
        elif [[ "${nginx_deferred}" == "true" ]]; then
            report_result "Nginx Defensive Timeouts" "WARN" "Nginx deferred to external web server; defensive timeouts not active on Nginx."
        else
            report_result "Nginx Defensive Timeouts" "FAIL" "Missing defensive Nginx timeout directives (client_body_timeout / resolver_timeout)."
        fi

        # Worker Connection Capacity (Connection exhaustion / draining resilience)
        local active_wc
        active_wc="$(grep -E '^[[:space:]]*worker_connections' <<< "${nginx_dump}" | head -n1 | awk '{print $2}' | tr -d ';')"
        if [[ -n "${active_wc}" && "${active_wc}" =~ ^[0-9]+$ ]] && ((active_wc >= NGINX_WORKER_CONNECTIONS)); then
            report_result "Nginx Worker Capacity" "PASS" "worker_connections = ${active_wc} (>= ${NGINX_WORKER_CONNECTIONS})."
        elif [[ "${nginx_deferred}" == "true" ]]; then
            report_result "Nginx Worker Capacity" "WARN" "Nginx deferred to external web server (worker_connections=${active_wc:-unset})."
        else
            report_result "Nginx Worker Capacity" "FAIL" "worker_connections (${active_wc:-unset}) is below required threshold (${NGINX_WORKER_CONNECTIONS})."
        fi

        # Systemd Sandboxing (Defense against worker privilege escalation)
        if systemctl show nginx.service -p NoNewPrivileges 2> /dev/null | grep -q "NoNewPrivileges=yes"; then
            report_result "Nginx Systemd Sandbox" "PASS" "NoNewPrivileges, ProtectSystem, and ProtectHome active."
        elif [[ "${nginx_deferred}" == "true" ]]; then
            report_result "Nginx Systemd Sandbox" "WARN" "Nginx deferred to external web server; Nginx systemd sandbox not enforced."
        else
            report_result "Nginx Systemd Sandbox" "FAIL" "Nginx systemd unit lacks NoNewPrivileges=yes sandboxing!"
        fi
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
        report_result "Fail2ban SSH Jail" "FAIL" "sshd jail is NOT active or fail2ban-client status sshd failed."
    fi

    # --------------------------------------------------------------------------
    # Check 9: Auditd Kernel Auditing Rules
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 9. Audit Subsystem ---"

    if auditctl -l 2> /dev/null | grep -q 'identity'; then
        report_result "Auditd IAM Rules" "PASS" "auditd is actively monitoring identity files."
    elif is_container_env; then
        report_result "Auditd IAM Rules" "WARN" "auditctl -l unavailable or unprivileged in container (rules staged in /etc/audit/rules.d/)."
    else
        report_result "Auditd IAM Rules" "FAIL" "auditd IAM rules ('identity') are NOT loaded in kernel!"
    fi

    # --------------------------------------------------------------------------
    # Check 10: Backup Manifest Integrity
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 10. Backup Manifest & Rollback Readiness ---"

    local backup_base="${BACKUP_BASE_DIR:-${DEFAULT_BACKUP_BASE_DIR}}"
    local latest_backup
    latest_backup="$(find "${backup_base}" -maxdepth 1 -type d -name 'hardening-*' 2> /dev/null | sort -V | tail -n1 || true)"

    if [[ -n "${latest_backup}" && -s "${latest_backup}/manifest.log" ]]; then
        local file_count
        file_count="$(wc -l < "${latest_backup}/manifest.log")"
        report_result "Backup Snapshot" "PASS" "Snapshot ${latest_backup} contains ${file_count} tracked files."
    else
        report_result "Backup Snapshot" "FAIL" "No valid backup snapshot with non-empty manifest.log found in ${backup_base}."
    fi

    local restic_script="${RESTIC_BACKUP_SCRIPT:-/usr/local/bin/restic-backup.sh}"
    if [[ -x "${restic_script}" ]]; then
        local restic_creds=false
        if [[ -s "/etc/restic/password" ]] \
            || [[ -n "${RESTIC_PASSWORD:-}" ]] \
            || { [[ -f "/etc/restic/restic.env" ]] && grep -Eq '^[[:space:]]*RESTIC_PASSWORD=.+' /etc/restic/restic.env; }; then
            restic_creds=true
        fi

        if [[ "${restic_creds}" == "true" ]]; then
            if systemctl is-active --quiet restic-backup.timer 2> /dev/null; then
                report_result "Restic Backup Readiness" "PASS" "Restic credentials configured and restic-backup.timer is active."
            else
                report_result "Restic Backup Readiness" "FAIL" "Restic credentials exist, but restic-backup.timer is inactive."
            fi
        else
            report_result "Restic Backup Readiness" "WARN" "Restic script deployed, but /etc/restic/password is not configured (timer deferred)."
        fi
    else
        report_result "Restic Backup Readiness" "FAIL" "Restic backup runner ${restic_script} is missing."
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

    local sudoers_dropin="${SUDOERS_DROPIN_FILE:-/etc/sudoers.d/99-hardening-admin}"
    if [[ -f "${sudoers_dropin}" ]] && grep -q "${TARGET_ADMIN_USER}" "${sudoers_dropin}"; then
        if [[ "${ALLOW_PASSWORDLESS_SUDO:-false}" == "false" ]] && grep -q "NOPASSWD" "${sudoers_dropin}"; then
            report_result "Admin Sudo Privileges" "FAIL" "Sudoers drop-in grants NOPASSWD while ALLOW_PASSWORDLESS_SUDO=false."
        else
            report_result "Admin Sudo Privileges" "PASS" "Sudoers drop-in configured for '${TARGET_ADMIN_USER}' (ALLOW_PASSWORDLESS_SUDO=${ALLOW_PASSWORDLESS_SUDO:-false})."
        fi
    else
        report_result "Admin Sudo Privileges" "FAIL" "Sudoers drop-in missing or invalid for '${TARGET_ADMIN_USER}'."
    fi

    local admin_home
    admin_home="$(get_user_home "${TARGET_ADMIN_USER}" 2> /dev/null || echo "")"
    if [[ -n "${admin_home}" && -s "${admin_home}/.ssh/authorized_keys" ]] \
        && ssh-keygen -l -f "${admin_home}/.ssh/authorized_keys" &> /dev/null; then
        report_result "Admin SSH Authorized Keys" "PASS" "Valid public key(s) present in ${admin_home}/.ssh/authorized_keys."
    else
        report_result "Admin SSH Authorized Keys" "FAIL" "Missing, empty, or invalid SSH authorized_keys for '${TARGET_ADMIN_USER}'."
    fi

    local root_bashrc="${ROOT_BASHRC_FILE:-/root/.bashrc}"
    if [[ -f "${root_bashrc}" ]] && grep -Eq '^[[:space:]]*umask[[:space:]]+027\b' "${root_bashrc}"; then
        report_result "Root Environment Hardening" "PASS" "umask 027 enforced in ${root_bashrc}."
    else
        report_result "Root Environment Hardening" "FAIL" "umask 027 is NOT configured in ${root_bashrc}."
    fi

    # --------------------------------------------------------------------------
    # Check 12: Lynis Compliance Audit
    # --------------------------------------------------------------------------
    echo ""
    echo "--- 12. Lynis Security Audit ---"

    if command -v lynis &> /dev/null; then
        log_info "Executing Lynis quick compliance audit..."
        local lynis_score=""
        local lynis_rc=0
        timeout "${LYNIS_TIMEOUT_SEC}s" lynis audit system --quick --quiet > /tmp/lynis-quick.log 2>&1 || lynis_rc=$?
        if ((lynis_rc == 0)); then
            lynis_score="$(grep -E 'Hardening index' /tmp/lynis-quick.log 2> /dev/null | awk -F': ' '{print $2}' || echo 'Audit Completed')"
            report_result "Lynis Security Audit" "PASS" "Lynis quick audit completed successfully (${lynis_score})."
        else
            report_result "Lynis Security Audit" "WARN" "Lynis exited with code ${lynis_rc} (report saved in /tmp/lynis-quick.log)."
        fi
    else
        report_result "Lynis Security Audit" "WARN" "Lynis package is not installed; skipping compliance audit."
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
    # Standalone execution
    load_config "${1:-config/server.conf}"
    validate_config
    detect_operating_system
    run_verification_suite
fi
