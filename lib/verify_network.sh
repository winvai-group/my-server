#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/verify_network.sh
# Purpose: Network, OpenSSH, UFW/APT protection, DoH egress, and Fail2ban checks
#          for the automated security verification suite.
# ==============================================================================

# Include guard
if [[ -n "${_LINUX_HARDENING_VERIFY_NETWORK_LOADED:-}" ]]; then
    # shellcheck disable=SC2317
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_VERIFY_NETWORK_LOADED=1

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

    local ss_line=""
    ss_line="$(ss -tulpn 2> /dev/null | grep -E ":${port}\b" || true)"
    if [[ -n "${ss_line}" ]]; then
        local ext_owner=""
        ext_owner="$(get_external_tcp_port_owner "${port}" 2> /dev/null || true)"
        if [[ -n "${ext_owner}" ]]; then
            report_result "${test_name}" "PASS" "Port ${port} is listening (external service: ${ext_owner})."
        elif grep -q '"nginx"' <<< "${ss_line}"; then
            report_result "${test_name}" "PASS" "Port ${port} is listening (Nginx)."
        elif grep -q 'users:((' <<< "${ss_line}"; then
            report_result "${test_name}" "PASS" "Port ${port} is listening (process confirmed)."
        else
            report_result "${test_name}" "WARN" "Port ${port} is listening (process ownership unavailable without elevated privileges)."
        fi
    elif [[ "${host_nginx_enabled}" == "false" ]]; then
        report_result "${test_name}" "WARN" "Port ${port} is not listening yet (host Nginx disabled via ENABLE_HOST_NGINX=false; awaiting external/container proxy)."
    else
        report_result "${test_name}" "FAIL" "Port ${port} is not listening."
    fi
}

#######################################
# Check 1: Listening Ports & Sockets Audit
#######################################
verify_listening_ports_section() {
    local host_nginx_enabled="$1"

    echo "--- 1. Listening Ports & Sockets ---"

    if ! ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" &> /dev/null; then
        report_result "Legacy Port 22 Closed" "PASS" "Port ${PORT_SSH_DEFAULT} is not listening."
    else
        report_result "Legacy Port 22 Closed" "FAIL" "Port ${PORT_SSH_DEFAULT} is still active on system!"
    fi

    if ss -tulpn | grep -E ":${TARGET_SSH_PORT}\b" &> /dev/null; then
        report_result "Custom SSH Port Active" "PASS" "SSH is listening on port ${TARGET_SSH_PORT}."
    else
        report_result "Custom SSH Port Active" "FAIL" "SSH is NOT listening on port ${TARGET_SSH_PORT}."
    fi

    verify_web_port_listener "${PORT_HTTP}" "HTTP Port ${PORT_HTTP} Active" "${host_nginx_enabled}"
    verify_web_port_listener "${PORT_HTTPS}" "HTTPS Port ${PORT_HTTPS} Active" "${host_nginx_enabled}"
}

#######################################
# Check 2: Full Effective OpenSSH Hardening Matrix (sshd -T)
#######################################
verify_ssh_hardening_section() {
    echo ""
    echo "--- 2. OpenSSH Hardening Configuration (sshd -T) ---"

    local effective_sshd
    effective_sshd="$(sshd -T 2> /dev/null || true)"

    if grep -qiE "^permitrootlogin[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH PermitRootLogin" "PASS" "PermitRootLogin is set to 'no'."
    else
        report_result "SSH PermitRootLogin" "FAIL" "PermitRootLogin is not 'no'."
    fi

    if grep -qiE "^passwordauthentication[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH PasswordAuthentication" "PASS" "PasswordAuthentication is set to 'no'."
    else
        report_result "SSH PasswordAuthentication" "FAIL" "PasswordAuthentication is not 'no'."
    fi

    if grep -qiE "^pubkeyauthentication[[:space:]]+yes$" <<< "${effective_sshd}"; then
        report_result "SSH PubkeyAuthentication" "PASS" "PubkeyAuthentication is set to 'yes'."
    else
        report_result "SSH PubkeyAuthentication" "FAIL" "PubkeyAuthentication is not enabled."
    fi

    if grep -qiE "^port[[:space:]]+${TARGET_SSH_PORT}$" <<< "${effective_sshd}"; then
        report_result "SSH Effective Port" "PASS" "Effective port is ${TARGET_SSH_PORT}."
    else
        report_result "SSH Effective Port" "FAIL" "Effective port does not match ${TARGET_SSH_PORT}."
    fi

    local expected_users_str="${SSH_ALLOWED_USERS:-${TARGET_ADMIN_USER}}"
    local allowusers_match=false
    if awk -v expected="${expected_users_str}" '
        BEGIN {
            n = split(expected, exp_arr, /[[:space:]]+/)
            for (i = 1; i <= n; i++) if (exp_arr[i] != "") exp_set[exp_arr[i]] = 1
        }
        tolower($1) == "allowusers" {
            saw_directive = 1
            for (i = 2; i <= NF; i++) if ($i != "") act_set[$i] = 1
        }
        END {
            if (!saw_directive) exit 1
            for (u in exp_set) if (!(u in act_set)) exit 1
            for (u in act_set) if (!(u in exp_set)) exit 1
            exit 0
        }
    ' <<< "${effective_sshd}"; then
        allowusers_match=true
    fi
    if [[ "${allowusers_match}" == "true" ]]; then
        report_result "SSH AllowUsers" "PASS" "AllowUsers matches expected exact set: '${expected_users_str}'."
    else
        local actual_allowusers
        actual_allowusers="$(awk 'tolower($1) == "allowusers" { for (i = 2; i <= NF; i++) printf "%s ", $i }' <<< "${effective_sshd}" | sed 's/[[:space:]]*$//')"
        report_result "SSH AllowUsers" "FAIL" "AllowUsers mismatch: expected '${expected_users_str}', got '${actual_allowusers:-unset}'."
    fi

    local expected_fwd="${SSH_ALLOW_TCP_FORWARDING:-${DEFAULT_SSH_ALLOW_TCP_FORWARDING}}"
    case "${expected_fwd}" in
        true) expected_fwd="yes" ;;
        false) expected_fwd="no" ;;
    esac
    if grep -qiE "^allowtcpforwarding[[:space:]]+${expected_fwd}$" <<< "${effective_sshd}"; then
        report_result "SSH AllowTcpForwarding" "PASS" "AllowTcpForwarding is set to '${expected_fwd}'."
    else
        report_result "SSH AllowTcpForwarding" "FAIL" "AllowTcpForwarding does not match expected '${expected_fwd}'."
    fi

    if grep -qiE "^gatewayports[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH GatewayPorts" "PASS" "GatewayPorts is set to 'no'."
    else
        report_result "SSH GatewayPorts" "FAIL" "GatewayPorts is not 'no'."
    fi

    if grep -qiE "^x11forwarding[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH X11Forwarding" "PASS" "X11Forwarding is set to 'no'."
    else
        report_result "SSH X11Forwarding" "FAIL" "X11Forwarding is not 'no'."
    fi

    if grep -qiE "^allowagentforwarding[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH AllowAgentForwarding" "PASS" "AllowAgentForwarding is set to 'no'."
    else
        report_result "SSH AllowAgentForwarding" "FAIL" "AllowAgentForwarding is not 'no'."
    fi

    if grep -qiE "^permittunnel[[:space:]]+no$" <<< "${effective_sshd}"; then
        report_result "SSH PermitTunnel" "PASS" "PermitTunnel is set to 'no'."
    else
        report_result "SSH PermitTunnel" "FAIL" "PermitTunnel is not 'no'."
    fi
}

#######################################
# Check 3: Deep Host Firewall (UFW) & APT Protection Audit
#######################################
verify_firewall_section() {
    echo ""
    echo "--- 3. Host Firewall Status & APT Protection ---"

    local ufw_verbose=""
    if command -v ufw &> /dev/null; then
        ufw_verbose="$(ufw status verbose 2> /dev/null || true)"
    fi

    if grep -qi "Status: active" <<< "${ufw_verbose}"; then
        report_result "UFW Status" "PASS" "UFW firewall is active and enforcing."

        if grep -qiE '^Default:[[:space:]]*deny[[:space:]]*\(incoming\)' <<< "${ufw_verbose}"; then
            report_result "UFW Default Incoming Policy" "PASS" "Default incoming policy is deny."
        else
            report_result "UFW Default Incoming Policy" "FAIL" "UFW default incoming policy is NOT deny!"
        fi

        if grep -qE "^${PORT_SSH_DEFAULT}(/(tcp|udp))?([[:space:]]+\([^)]+\))?[[:space:]]+(ALLOW|LIMIT)([[:space:]]+IN|[[:space:]]+Anywhere|$)" <<< "${ufw_verbose}"; then
            report_result "UFW Legacy Port 22 Closed" "FAIL" "Legacy port ${PORT_SSH_DEFAULT} is still allowed in UFW rules!"
        else
            report_result "UFW Legacy Port 22 Closed" "PASS" "Legacy port ${PORT_SSH_DEFAULT} is absent from UFW allow/limit rules."
        fi

        local missing_ports=()
        local req_port
        for req_port in "${PORT_HTTP}" "${PORT_HTTPS}" "${TARGET_SSH_PORT}"; do
            if ! grep -qE "^${req_port}/tcp[[:space:]]+(ALLOW|LIMIT)\b" <<< "${ufw_verbose}"; then
                missing_ports+=("${req_port}/tcp")
            fi
        done
        local extra_p
        for extra_p in ${UFW_EXTRA_TCP_PORTS:-}; do
            if ! grep -qE "^${extra_p}/tcp[[:space:]]+(ALLOW|LIMIT)\b" <<< "${ufw_verbose}"; then
                missing_ports+=("${extra_p}/tcp")
            fi
        done
        for extra_p in ${UFW_EXTRA_UDP_PORTS:-}; do
            if ! grep -qE "^${extra_p}/udp[[:space:]]+(ALLOW|LIMIT)\b" <<< "${ufw_verbose}"; then
                missing_ports+=("${extra_p}/udp")
            fi
        done
        if [[ "${#missing_ports[@]}" -eq 0 ]]; then
            report_result "UFW Required Inbound Ports" "PASS" "Active rules allow ${PORT_HTTP}/tcp, ${PORT_HTTPS}/tcp, ${TARGET_SSH_PORT}/tcp, and all configured extra ports."
        else
            report_result "UFW Required Inbound Ports" "FAIL" "Missing UFW allow/limit rule(s) for: ${missing_ports[*]}"
        fi
    else
        report_result "UFW Status" "FAIL" "UFW firewall is missing or inactive."
    fi

    local protect_pin="${PROTECT_UFW_APT_PIN:-${DEFAULT_PROTECT_UFW_APT_PIN}}"
    local apt_pin_file="${APT_UFW_PIN_FILE:-/etc/apt/preferences.d/99-hardening-firewall}"
    if [[ "${protect_pin}" == "true" ]]; then
        if [[ -f "${apt_pin_file}" ]] \
            && grep -qE 'Package:.*iptables-persistent' "${apt_pin_file}" \
            && grep -qE 'Pin-Priority:[[:space:]]*-1' "${apt_pin_file}"; then
            report_result "UFW APT Pin Protection" "PASS" "APT pin active at ${apt_pin_file} (blocks iptables-persistent/netfilter-persistent)."
        else
            report_result "UFW APT Pin Protection" "FAIL" "UFW APT pin missing or invalid at ${apt_pin_file}."
        fi
    fi

    if command -v dpkg-query &> /dev/null; then
        local conflict_pkg=""
        local pkg_name
        for pkg_name in iptables-persistent netfilter-persistent; do
            if dpkg-query -W -f='${Status}\n' "${pkg_name}" 2> /dev/null | grep -q "install ok installed"; then
                conflict_pkg="${conflict_pkg:+${conflict_pkg}, }${pkg_name}"
            fi
        done
        if [[ -n "${conflict_pkg}" ]]; then
            report_result "Conflicting Firewall Packages" "FAIL" "Conflicting package(s) installed: ${conflict_pkg}"
        else
            report_result "Conflicting Firewall Packages" "PASS" "iptables-persistent and netfilter-persistent are not installed."
        fi
    fi
}

#######################################
# Check 4: Outgoing DoH Resolution & WAN Port 53 Egress Block (UDP & TCP)
#######################################
verify_doh_dns_section() {
    echo ""
    echo "--- 4. DoH Resolution & Plaintext Port 53 Block ---"

    local dns_mode="${DNS_MODE:-${DEFAULT_DNS_MODE}}"
    if [[ "${dns_mode}" == "system-default" ]]; then
        if getent ahosts example.com > /dev/null 2>&1; then
            report_result "System Default DNS Resolution" "PASS" "DNS_MODE=system-default active; system resolver resolves example.com."
        else
            report_result "System Default DNS Resolution" "FAIL" "DNS_MODE=system-default active, but system resolver failed to resolve example.com."
        fi
        report_result "External Plaintext Port 53 Block" "WARN" "Skipped (DNS_MODE=system-default preserves existing WAN port 53 egress)."
        return 0
    fi

    if ! command -v dig &> /dev/null; then
        report_result "Local DoH Query" "FAIL" "'dig' utility is not installed; cannot verify local DoH resolution."
        report_result "External Plaintext Port 53 UDP Block" "FAIL" "'dig' utility is not installed; cannot verify UDP port 53 egress block."
        report_result "External Plaintext Port 53 TCP Block" "FAIL" "'dig' utility is not installed; cannot verify TCP port 53 egress block."
        return 0
    fi

    local doh_attempts="${VERIFY_DOH_ATTEMPTS:-${MAX_SERVICE_WAIT_ATTEMPTS}}"
    local doh_ready=false
    local doh_i
    for ((doh_i = 1; doh_i <= doh_attempts; doh_i++)); do
        if verify_dns_resolution "${LOOPBACK_IPV4}" "example.com" "" "${DIG_TIMEOUT_SEC}" 2; then
            doh_ready=true
            break
        fi
        if ((doh_i < doh_attempts)); then
            sleep "${SLEEP_STEP_SEC}"
        fi
    done

    if [[ "${doh_ready}" == "true" ]]; then
        report_result "Local DoH Query" "PASS" "Strict DNS query (NOERROR + A/AAAA) via local DoH proxy (@${LOOPBACK_IPV4}) succeeded."
    else
        report_result "Local DoH Query" "FAIL" "Local DoH proxy failed strict NOERROR + A/AAAA validation."
    fi

    if verify_dns_resolution "${TEST_EXTERNAL_DNS_IP}" "example.com" "" "${DIG_TIMEOUT_SEC}" 1; then
        report_result "External Plaintext Port 53 UDP Block" "FAIL" "Plaintext UDP DNS query to ${TEST_EXTERNAL_DNS_IP}:53 succeeded! Egress leak detected."
    else
        report_result "External Plaintext Port 53 UDP Block" "PASS" "Plaintext UDP DNS query to ${TEST_EXTERNAL_DNS_IP}:53 correctly blocked/dropped."
    fi

    if verify_dns_resolution "${TEST_EXTERNAL_DNS_IP}" "example.com" "+tcp" "${DIG_TIMEOUT_SEC}" 1; then
        report_result "External Plaintext Port 53 TCP Block" "FAIL" "Plaintext TCP DNS query to ${TEST_EXTERNAL_DNS_IP}:53 succeeded! TCP egress leak detected."
    else
        report_result "External Plaintext Port 53 TCP Block" "PASS" "Plaintext TCP DNS query to ${TEST_EXTERNAL_DNS_IP}:53 correctly blocked/dropped."
    fi
}

#######################################
# Check 8: Fail2ban Service, Backend Consistency, Logs & Conditional Nginx Jails
#######################################
verify_fail2ban_section() {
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

    local jail_local="${FAIL2BAN_JAIL_LOCAL:-/etc/fail2ban/jail.local}"
    local configured_banaction=""
    if [[ -r "${jail_local}" ]]; then
        configured_banaction="$(awk -F= '/^[[:space:]]*banaction[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2; exit}' "${jail_local}")"
    fi

    local banaction_ok=false
    local banaction_detail=""
    case "${configured_banaction}" in
        ufw)
            if command -v ufw &> /dev/null && ufw status 2> /dev/null | grep -qi "Status: active"; then
                banaction_ok=true
                banaction_detail="banaction=ufw and ufw firewall is installed and active."
            else
                banaction_detail="banaction=ufw in ${jail_local}, but ufw is missing or inactive!"
            fi
            ;;
        nftables-multiport)
            if command -v nft &> /dev/null; then
                banaction_ok=true
                banaction_detail="banaction=nftables-multiport and nft binary is available."
            else
                banaction_detail="banaction=nftables-multiport in ${jail_local}, but nft binary is missing!"
            fi
            ;;
        iptables-multiport)
            if command -v iptables &> /dev/null; then
                banaction_ok=true
                banaction_detail="banaction=iptables-multiport and iptables binary is available."
            else
                banaction_detail="banaction=iptables-multiport in ${jail_local}, but iptables binary is missing!"
            fi
            ;;
        "")
            banaction_detail="Missing banaction directive or unreadable ${jail_local}."
            ;;
        *)
            banaction_detail="Unsupported banaction '${configured_banaction}' in ${jail_local}."
            ;;
    esac

    if [[ "${banaction_ok}" == "true" ]]; then
        report_result "Fail2ban Banaction Backend" "PASS" "${banaction_detail}"
    else
        report_result "Fail2ban Banaction Backend" "FAIL" "${banaction_detail}"
    fi

    local f2b_errors=""
    local f2b_log="${FAIL2BAN_LOG_FILE:-/var/log/fail2ban.log}"
    if [[ -r "${f2b_log}" ]]; then
        f2b_errors="$(tail -n 200 "${f2b_log}" 2> /dev/null | grep -E 'ERROR.*action|ufw: not found' | tail -n 3 || true)"
    fi
    if [[ -z "${f2b_errors}" ]] && command -v journalctl &> /dev/null; then
        f2b_errors="$(journalctl -u fail2ban --since "24 hours ago" --no-pager 2> /dev/null | grep -E 'ERROR.*action|ufw: not found' | tail -n 3 || true)"
    fi
    if [[ -z "${f2b_errors}" ]]; then
        report_result "Fail2ban Action Errors" "PASS" "No recent Fail2ban action execution errors detected."
    else
        report_result "Fail2ban Action Errors" "FAIL" "Detected Fail2ban action error(s): ${f2b_errors}"
    fi

    local nginx_jails_mode="${FAIL2BAN_ENABLE_NGINX_JAILS:-${DEFAULT_FAIL2BAN_ENABLE_NGINX_JAILS}}"
    local host_nginx="${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}"
    local expect_nginx_jails="false"
    if [[ "${nginx_jails_mode}" == "true" ]] || [[ "${nginx_jails_mode}" == "auto" && "${host_nginx}" == "true" ]]; then
        expect_nginx_jails="true"
    fi

    local http_auth_active=false
    local botsearch_active=false
    if command -v fail2ban-client &> /dev/null; then
        fail2ban-client status nginx-http-auth &> /dev/null && http_auth_active=true
        fail2ban-client status nginx-botsearch &> /dev/null && botsearch_active=true
    fi

    if [[ "${expect_nginx_jails}" == "true" ]]; then
        if [[ "${http_auth_active}" == "true" && "${botsearch_active}" == "true" ]]; then
            report_result "Fail2ban Nginx Jails" "PASS" "nginx-http-auth and nginx-botsearch jails are active."
        else
            report_result "Fail2ban Nginx Jails" "FAIL" "Expected Nginx jails active (ENABLE_HOST_NGINX=${host_nginx}, FAIL2BAN_ENABLE_NGINX_JAILS=${nginx_jails_mode}), but one or both are inactive."
        fi
    else
        if [[ "${http_auth_active}" == "false" && "${botsearch_active}" == "false" ]]; then
            report_result "Fail2ban Nginx Jails" "PASS" "Nginx jails are disabled as configured (ENABLE_HOST_NGINX=${host_nginx}, FAIL2BAN_ENABLE_NGINX_JAILS=${nginx_jails_mode})."
        else
            report_result "Fail2ban Nginx Jails" "FAIL" "Nginx jails are unexpectedly active while disabled by configuration!"
        fi
    fi
}
