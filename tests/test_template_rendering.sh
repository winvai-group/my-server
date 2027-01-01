#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_template_rendering.sh
# Purpose: Unit tests for SSH drop-in, Restic backup, Fail2ban, and Nginx templates.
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
# shellcheck source=lib/phase2_ssh.sh
source "${REPO_ROOT}/lib/phase2_ssh.sh"
# shellcheck source=lib/phase3_perimeter.sh
source "${REPO_ROOT}/lib/phase3_perimeter.sh"
# shellcheck source=lib/phase4_kernel.sh
source "${REPO_ROOT}/lib/phase4_kernel.sh"
# shellcheck source=lib/phase5_nginx.sh
source "${REPO_ROOT}/lib/phase5_nginx.sh"

test_phase2_ssh_dropin_and_sanitization() {
    echo "=== Running Phase 2 SSH Drop-In & Sanitization Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local dropin="${sandbox}/00-hardening.conf"
    TARGET_SSH_PORT=2222
    TARGET_ADMIN_USER="secadmin"
    SSH_ALLOW_TCP_FORWARDING="no"
    render_ssh_hardening_dropin "${dropin}"

    local content
    content="$(< "${dropin}")"
    assert_match "Port 2222" "${content}" "00-hardening.conf sets custom TARGET_SSH_PORT"
    assert_match "PermitRootLogin no" "${content}" "00-hardening.conf enforces PermitRootLogin no"
    assert_match "AllowTcpForwarding no" "${content}" "00-hardening.conf enforces AllowTcpForwarding no"
    assert_match "GatewayPorts no" "${content}" "00-hardening.conf enforces GatewayPorts no"
    assert_match "PermitTunnel no" "${content}" "00-hardening.conf enforces PermitTunnel no"
    assert_match "LogLevel VERBOSE" "${content}" "00-hardening.conf enforces LogLevel VERBOSE"
    assert_match "KexAlgorithms " "${content}" "00-hardening.conf defines explicit KexAlgorithms"
    assert_match "Ciphers " "${content}" "00-hardening.conf defines explicit Ciphers"
    assert_match "MACs " "${content}" "00-hardening.conf defines explicit MACs"

    # Granular SSH_ALLOW_TCP_FORWARDING='local' and 'yes' preserve GatewayPorts no & PermitTunnel no
    SSH_ALLOW_TCP_FORWARDING="local"
    render_ssh_hardening_dropin "${dropin}"
    local content_local
    content_local="$(< "${dropin}")"
    assert_match "AllowTcpForwarding local" "${content_local}" "00-hardening.conf renders AllowTcpForwarding local"
    assert_match "GatewayPorts no" "${content_local}" "00-hardening.conf enforces GatewayPorts no in local mode"
    assert_match "PermitTunnel no" "${content_local}" "00-hardening.conf enforces PermitTunnel no in local mode"

    SSH_ALLOW_TCP_FORWARDING="yes"
    render_ssh_hardening_dropin "${dropin}"
    local content_yes
    content_yes="$(< "${dropin}")"
    assert_match "AllowTcpForwarding yes" "${content_yes}" "00-hardening.conf renders AllowTcpForwarding yes"
    assert_match "GatewayPorts no" "${content_yes}" "00-hardening.conf enforces GatewayPorts no in yes mode"
    assert_match "PermitTunnel no" "${content_yes}" "00-hardening.conf enforces PermitTunnel no in yes mode"

    # validate_config accepts no/local/yes and normalizes true/false, rejects invalid values
    local pubkey_file="${sandbox}/test_key.pub"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${pubkey_file}"
    local val_conf="${sandbox}/val.conf"
    cp "${REPO_ROOT}/config/server.conf.example" "${val_conf}"
    chmod "${PERM_SECURE_CONFIG}" "${val_conf}"
    printf '\nTARGET_ADMIN_SSH_PUBKEY_FILE="%s"\n' "${pubkey_file}" >> "${val_conf}"

    local rc=0
    for fwd_val in no local yes true false; do
        rc=0
        (
            load_config "${val_conf}" > /dev/null 2>&1
            SSH_ALLOW_TCP_FORWARDING="${fwd_val}"
            validate_config > /dev/null 2>&1
        ) || rc=$?
        assert_equals "0" "${rc}" "validate_config accepts SSH_ALLOW_TCP_FORWARDING='${fwd_val}'"
    done

    rc=0
    (
        load_config "${val_conf}" > /dev/null 2>&1
        SSH_ALLOW_TCP_FORWARDING="remote"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "validate_config rejects invalid SSH_ALLOW_TCP_FORWARDING='remote'"

    # Verify sanitize_sshd_directives neutralizes all PermitRootLogin permissive variants
    local cloud_init_conf="${sandbox}/50-cloud-init.conf"
    cat << 'EOF' > "${cloud_init_conf}"
Port 22
PasswordAuthentication yes
PermitRootLogin prohibit-password
PermitRootLogin without-password
PermitRootLogin forced-commands-only
PermitRootLogin yes
EOF
    sanitize_sshd_directives "${cloud_init_conf}"

    local sanitized
    sanitized="$(< "${cloud_init_conf}")"
    assert_match "#Port overridden by 00-hardening\.conf" "${sanitized}" \
        "sanitize_sshd_directives comments out legacy Port 22"
    assert_match "PasswordAuthentication no" "${sanitized}" \
        "sanitize_sshd_directives neutralizes PasswordAuthentication yes"
    if grep -qE 'prohibit-password|without-password|forced-commands-only|PermitRootLogin yes' <<< "${sanitized}"; then
        log_test_fail "sanitize_sshd_directives neutralizes all permissive PermitRootLogin modes" \
            "Found lingering permissive PermitRootLogin in: ${sanitized}"
    else
        log_test_pass "sanitize_sshd_directives neutralizes all permissive PermitRootLogin modes"
    fi

    # Verify phase2_ssh.sh no longer restarts ssh.socket or stops ssh.service on port-22 fallback
    local phase2_src
    phase2_src="$(< "${REPO_ROOT}/lib/phase2_ssh.sh")"
    if grep -qE 'systemctl[[:space:]]+(stop[[:space:]]+ssh\.service|restart[[:space:]]+ssh\.socket)' <<< "${phase2_src}"; then
        log_test_fail "phase2_ssh.sh removes ssh.socket rollback bug" "Found forbidden stop ssh.service / restart ssh.socket"
    else
        log_test_pass "phase2_ssh.sh removes ssh.socket rollback bug"
    fi

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_restic_backup_template_error_handling() {
    echo "=== Running Restic Backup Template Error Handling Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local rendered="${sandbox}/restic-backup.sh"
    sed -e "s|{{RESTIC_REPOSITORY}}|${sandbox}/repo|g" \
        -e "s|{{BACKUP_RETENTION_DAYS}}|30|g" \
        "${REPO_ROOT}/templates/restic/restic-backup.sh.template" > "${rendered}"
    chmod +x "${rendered}"

    local rendered_txt
    rendered_txt="$(< "${rendered}")"
    if grep -q '|| true' <<< "${rendered_txt}"; then
        log_test_fail "restic-backup.sh.template contains no '|| true' error suppression" "Found '|| true'"
    else
        log_test_pass "restic-backup.sh.template contains no '|| true' error suppression"
    fi
    assert_match 'restic -r "\$\{RESTIC_REPO\}" unlock' "${rendered_txt}" \
        "restic-backup.sh.template runs pre-backup unlock"
    assert_match -- '--exclude "\$\{normalized_repo\}"' "${rendered_txt}" \
        "restic-backup.sh.template excludes local RESTIC_REPO"
    local restic_svc_txt
    restic_svc_txt="$(< "${REPO_ROOT}/templates/restic/restic-backup.service.template")"
    if grep -qE '^Environment=RESTIC_CACHE_DIR=/var/cache/restic-backup$' <<< "${restic_svc_txt}"; then
        log_test_pass "restic-backup.service.template sets RESTIC_CACHE_DIR for ProtectHome=read-only"
    else
        log_test_fail "restic-backup.service.template sets RESTIC_CACHE_DIR for ProtectHome=read-only" "Directive missing"
    fi
    if grep -qE '^CacheDirectory=restic-backup$' <<< "${restic_svc_txt}"; then
        log_test_pass "restic-backup.service.template sets CacheDirectory=restic-backup"
    else
        log_test_fail "restic-backup.service.template sets CacheDirectory=restic-backup" "Directive missing"
    fi

    # WP-02: escape_sed_replacement renders '&' and '|' literally in RESTIC_REPOSITORY
    local special_repo="/var/lib/restic&backup|dir"
    local esc_special
    esc_special="$(escape_sed_replacement "${special_repo}")"
    local rendered_special="${sandbox}/restic-special.sh"
    sed -e "s|{{RESTIC_REPOSITORY}}|${esc_special}|g" \
        -e "s|{{BACKUP_RETENTION_DAYS}}|30|g" \
        "${REPO_ROOT}/templates/restic/restic-backup.sh.template" > "${rendered_special}"
    assert_match 'RESTIC_REPO="/var/lib/restic&backup\|dir"' "$(< "${rendered_special}")" \
        "escape_sed_replacement renders & and | literally in RESTIC_REPOSITORY"

    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}"
    local trace_log="${sandbox}/restic_calls.log"
    cat << 'EOF' > "${mock_bin}/restic"
#!/bin/bash
echo "$*" >> "${MOCK_RESTIC_TRACE}"
for arg in "$@"; do
    case "${arg}" in
        cat|unlock) exit 0 ;;
        backup) exit "${MOCK_RESTIC_BACKUP_RC:-0}" ;;
        forget) exit 0 ;;
    esac
done
exit 0
EOF
    chmod +x "${mock_bin}/restic"

    # Case 1: Fatal backup error (exit code 1) must NOT call 'forget --prune'
    : > "${trace_log}"
    local rc_fail=0
    PATH="${mock_bin}:${PATH}" RESTIC_PASSWORD="unit-test-password" MOCK_RESTIC_TRACE="${trace_log}" \
        MOCK_RESTIC_BACKUP_RC=1 "${rendered}" > /dev/null 2>&1 || rc_fail=$?
    assert_equals "1" "${rc_fail}" "Restic backup failure (exit 1) aborts script with exit 1"
    if grep -q 'forget' "${trace_log}"; then
        log_test_fail "Restic backup failure skips forget --prune" "forget was unexpectedly called"
    else
        log_test_pass "Restic backup failure skips forget --prune"
    fi

    # Case 2: Warning exit code 3 must log warning and proceed to 'forget --prune'
    : > "${trace_log}"
    local rc_warn=0
    PATH="${mock_bin}:${PATH}" RESTIC_PASSWORD="unit-test-password" MOCK_RESTIC_TRACE="${trace_log}" \
        MOCK_RESTIC_BACKUP_RC=3 "${rendered}" > /dev/null 2>&1 || rc_warn=$?
    assert_equals "0" "${rc_warn}" "Restic backup warning (exit 3) proceeds cleanly"
    assert_match "forget --keep-daily 30 --prune" "$(< "${trace_log}")" \
        "Restic backup warning (exit 3) runs retention pruning"

    # Case 3: Webhook rejects non-HTTPS URLs (http://, file://) without invoking curl (WP-11)
    local curl_trace="${sandbox}/curl_trace.log"
    cat << 'EOF' > "${mock_bin}/curl"
#!/bin/bash
printf '%s\n' "$*" >> "${MOCK_CURL_TRACE}"
exit 0
EOF
    chmod +x "${mock_bin}/curl"
    local hook_err=""
    local bad_url
    for bad_url in "http://example.com/hook" "file:///etc/passwd"; do
        : > "${curl_trace}"
        hook_err="$(PATH="${mock_bin}:${PATH}" RESTIC_PASSWORD="unit-test-password" MOCK_RESTIC_TRACE="${trace_log}" \
            MOCK_CURL_TRACE="${curl_trace}" MOCK_RESTIC_BACKUP_RC=1 \
            RESTIC_FAILURE_WEBHOOK_URL="${bad_url}" "${rendered}" 2>&1 || true)"
        if [[ -s "${curl_trace}" ]]; then
            log_test_fail "Restic webhook rejects ${bad_url} without invoking curl" "curl was invoked: $(< "${curl_trace}")"
        else
            log_test_pass "Restic webhook rejects ${bad_url} without invoking curl"
        fi
        assert_match "WARN: Ignoring invalid RESTIC_FAILURE_WEBHOOK_URL" "${hook_err}" \
            "Restic webhook warns on rejected URL ${bad_url}"
    done

    # Case 4: Valid HTTPS webhook calls curl with --proto '=https' --tlsv1.2 and valid JSON even with special chars in hostname
    cat << 'EOF' > "${mock_bin}/hostname"
#!/bin/bash
printf 'host"quote\\slash\n'
EOF
    chmod +x "${mock_bin}/hostname"
    : > "${curl_trace}"
    PATH="${mock_bin}:${PATH}" RESTIC_PASSWORD="unit-test-password" MOCK_RESTIC_TRACE="${trace_log}" \
        MOCK_CURL_TRACE="${curl_trace}" MOCK_RESTIC_BACKUP_RC=1 \
        RESTIC_FAILURE_WEBHOOK_URL="https://hooks.example.com/restic" "${rendered}" > /dev/null 2>&1 || true
    local curl_args
    curl_args="$(< "${curl_trace}")"
    assert_match "--proto =https --tlsv1\.2" "${curl_args}" \
        "Restic webhook passes --proto =https --tlsv1.2 to curl"
    local json_valid=""
    json_valid="$(
        python3 - "${curl_args}" << 'PYEOF'
import json
import re
import sys

s = sys.argv[1]
m = re.search(r"(\{.*\})", s)
if not m:
    print("MISSING")
    sys.exit(0)
obj = json.loads(m.group(1))
print("OK" if "restic-backup failed on host\"quote\\slash" in obj.get("text", "") else "BAD")
PYEOF
    )"
    assert_equals "OK" "${json_valid}" "Restic webhook builds valid escaped JSON payload for special hostname chars"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_fail2ban_and_nginx_templates() {
    echo "=== Running Fail2ban & Nginx Template Rendering Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # Fail2ban jail.local.template check (enabled and disabled Nginx jails + banaction)
    local jail_rendered="${sandbox}/jail.local"
    TARGET_SSH_PORT=2222
    render_fail2ban_jail_local "${jail_rendered}" "ufw" "true"

    local nginx_jails
    nginx_jails="$(awk '/^\[nginx-/{flag=1} flag{print}' "${jail_rendered}")"
    if grep -q 'backend[[:space:]]*=[[:space:]]*systemd' <<< "${nginx_jails}"; then
        log_test_fail "Fail2ban Nginx jails do not use systemd backend" "Found backend = systemd in Nginx jails"
    else
        log_test_pass "Fail2ban Nginx jails do not use systemd backend"
    fi
    assert_match 'enabled[[:space:]]*=[[:space:]]*true' "${nginx_jails}" \
        "Fail2ban Nginx jails render enabled = true when enabled"
    assert_match 'banaction[[:space:]]*=[[:space:]]*ufw' "$(< "${jail_rendered}")" \
        "Fail2ban jail.local renders banaction = ufw"
    assert_match 'logpath[[:space:]]*=[[:space:]]*%\(nginx_error_log\)s' "${nginx_jails}" \
        "Fail2ban nginx-http-auth monitors %(nginx_error_log)s"
    assert_match 'logpath[[:space:]]*=[[:space:]]*%\(nginx_access_log\)s' "${nginx_jails}" \
        "Fail2ban nginx-botsearch monitors %(nginx_access_log)s"

    local jail_disabled="${sandbox}/jail_disabled.local"
    render_fail2ban_jail_local "${jail_disabled}" "nftables-multiport" "false"
    local nginx_jails_disabled
    nginx_jails_disabled="$(awk '/^\[nginx-/{flag=1} flag{print}' "${jail_disabled}")"
    assert_match 'banaction[[:space:]]*=[[:space:]]*nftables-multiport' "$(< "${jail_disabled}")" \
        "Fail2ban jail.local renders banaction = nftables-multiport"
    assert_match 'enabled[[:space:]]*=[[:space:]]*false' "${nginx_jails_disabled}" \
        "Fail2ban Nginx jails render enabled = false when disabled"
    if grep -q 'enabled[[:space:]]*=[[:space:]]*true' <<< "${nginx_jails_disabled}"; then
        log_test_fail "Fail2ban disabled Nginx jails omit enabled = true" "Found enabled = true"
    else
        log_test_pass "Fail2ban disabled Nginx jails omit enabled = true"
    fi

    # resolve_fail2ban_nginx_enabled combinations
    assert_equals "true" "$(FAIL2BAN_ENABLE_NGINX_JAILS=auto ENABLE_HOST_NGINX=true resolve_fail2ban_nginx_enabled)" \
        "resolve_fail2ban_nginx_enabled(auto, host=true) returns true"
    assert_equals "false" "$(FAIL2BAN_ENABLE_NGINX_JAILS=auto ENABLE_HOST_NGINX=false resolve_fail2ban_nginx_enabled)" \
        "resolve_fail2ban_nginx_enabled(auto, host=false) returns false"
    assert_equals "true" "$(FAIL2BAN_ENABLE_NGINX_JAILS=true ENABLE_HOST_NGINX=false resolve_fail2ban_nginx_enabled)" \
        "resolve_fail2ban_nginx_enabled(true, host=false) returns true"
    assert_equals "false" "$(FAIL2BAN_ENABLE_NGINX_JAILS=false ENABLE_HOST_NGINX=true resolve_fail2ban_nginx_enabled)" \
        "resolve_fail2ban_nginx_enabled(false, host=true) returns false"

    # deploy_ufw_apt_pin and verify_fail2ban_banaction_ready
    local pin_file="${sandbox}/99-hardening-firewall"
    APT_UFW_PIN_FILE="${pin_file}" PROTECT_UFW_APT_PIN="true" BACKUP_BASE_DIR="${sandbox}/backups" deploy_ufw_apt_pin > /dev/null 2>&1
    assert_file_exists "${pin_file}" "deploy_ufw_apt_pin creates APT preference file when enabled"
    assert_match 'Pin-Priority: -1' "$(< "${pin_file}")" "APT preference file pins conflicting packages at -1"
    APT_UFW_PIN_FILE="${pin_file}" PROTECT_UFW_APT_PIN="false" BACKUP_BASE_DIR="${sandbox}/backups" deploy_ufw_apt_pin > /dev/null 2>&1
    if [[ ! -f "${pin_file}" ]]; then
        log_test_pass "deploy_ufw_apt_pin removes APT preference file when disabled"
    else
        log_test_fail "deploy_ufw_apt_pin removes APT preference file when disabled" "File still exists"
    fi

    local f2b_mock_bin="${sandbox}/f2b_bin"
    local action_dir="${sandbox}/action.d"
    mkdir -p "${f2b_mock_bin}" "${action_dir}"
    cat << 'EOF' > "${f2b_mock_bin}/ufw"
#!/bin/bash
echo "Status: inactive"
EOF
    cat << 'EOF' > "${f2b_mock_bin}/nft"
#!/bin/bash
exit 0
EOF
    chmod +x "${f2b_mock_bin}"/*
    local rc_f2b=0
    (
        PATH="${f2b_mock_bin}:/bin:/usr/bin"
        verify_fail2ban_banaction_ready "ufw"
    ) > /dev/null 2>&1 || rc_f2b=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc_f2b}" \
        "verify_fail2ban_banaction_ready aborts when banaction=ufw but ufw is inactive"

    touch "${action_dir}/nftables.conf"
    rc_f2b=0
    (
        PATH="${f2b_mock_bin}:/bin:/usr/bin"
        FAIL2BAN_ACTION_DIR="${action_dir}"
        verify_fail2ban_banaction_ready "nftables-multiport"
    ) > /dev/null 2>&1 || rc_f2b=$?
    assert_equals "0" "${rc_f2b}" \
        "verify_fail2ban_banaction_ready passes for nftables-multiport when nft and nftables.conf exist"

    # should_preserve_doh_egress detects '53/udp on eth0 DENY OUT' even when dnscrypt-proxy is inactive
    cat << 'EOF' > "${f2b_mock_bin}/ufw"
#!/bin/bash
echo "Status: active"
echo "53/udp on eth0             DENY OUT    Anywhere"
EOF
    cat << 'EOF' > "${f2b_mock_bin}/systemctl"
#!/bin/bash
exit 3
EOF
    chmod +x "${f2b_mock_bin}/ufw" "${f2b_mock_bin}/systemctl"
    local rc_doh_preserve=0
    (
        PATH="${f2b_mock_bin}:/bin:/usr/bin"
        should_preserve_doh_egress
    ) || rc_doh_preserve=$?
    assert_equals "0" "${rc_doh_preserve}" \
        "should_preserve_doh_egress detects interface-scoped '53/udp on eth0 DENY OUT' rules"

    # Phase 4 apport & coredump limit rendering
    local apport_file="${sandbox}/apport"
    local coredump_file="${sandbox}/99-hardening-coredump.conf"
    local systemctl_log="${sandbox}/systemctl_calls.log"
    printf 'enabled=1\n' > "${apport_file}"
    : > "${systemctl_log}"
    cat << EOF > "${f2b_mock_bin}/systemctl"
#!/bin/bash
printf '%s\n' "\$*" >> "${systemctl_log}"
exit 0
EOF
    chmod +x "${f2b_mock_bin}/systemctl"
    (
        PATH="${f2b_mock_bin}:/bin:/usr/bin"
        APPORT_DEFAULT_FILE="${apport_file}"
        COREDUMP_LIMITS_FILE="${coredump_file}"
        BACKUP_BASE_DIR="${sandbox}/backups"
        disable_apport_and_coredumps > /dev/null 2>&1
    )
    assert_match '^enabled=0$' "$(< "${apport_file}")" "disable_apport_and_coredumps sets enabled=0 in apport config"
    assert_match '^\* hard core 0$' "$(< "${coredump_file}")" "disable_apport_and_coredumps writes CIS '* hard core 0' limit"
    assert_match 'stop apport\.service' "$(< "${systemctl_log}")" "disable_apport_and_coredumps stops apport.service unconditionally (SysV-safe)"
    assert_match 'mask apport\.service' "$(< "${systemctl_log}")" "disable_apport_and_coredumps masks apport.service and timers"

    # Nginx global 99-hardening.conf.template check
    local nginx_global="${sandbox}/99-hardening.conf"
    sed -e "s|{{NGINX_RATE_LIMIT_GENERAL_RATE}}|20r/s|g" \
        -e "s|{{NGINX_CLIENT_BODY_TIMEOUT}}|10|g" \
        -e "s|{{NGINX_CLIENT_HEADER_TIMEOUT}}|10|g" \
        -e "s|{{NGINX_SEND_TIMEOUT}}|10|g" \
        -e "s|{{NGINX_RESOLVER_TIMEOUT}}|5|g" \
        "${REPO_ROOT}/templates/nginx/99-hardening.conf.template" > "${nginx_global}"

    local nginx_global_txt
    nginx_global_txt="$(< "${nginx_global}")"
    # shellcheck disable=SC2016
    assert_match 'map \$http_upgrade \$connection_upgrade' "${nginx_global_txt}" \
        "Nginx 99-hardening.conf defines connection_upgrade map"
    if grep -qE "(^|[:'[:space:]])DHE-RSA-" <<< "${nginx_global_txt}"; then
        log_test_fail "Nginx 99-hardening.conf excludes legacy DHE-RSA ciphers" "Found DHE-RSA- in ssl_ciphers"
    else
        log_test_pass "Nginx 99-hardening.conf excludes legacy DHE-RSA ciphers"
    fi

    # Nginx site rendering (Nginx >= 1.25.1 e.g. Ubuntu 26.04 vs Nginx 1.24.0 e.g. Ubuntu 24.04)
    PRIMARY_DOMAIN="app.example.com"
    ADDITIONAL_DOMAINS="www.example.com"
    NGINX_BACKEND_HOST="127.0.0.1"
    NGINX_BACKEND_PORT=8080

    local http_out="${sandbox}/site-http.conf"
    local https_2604="${sandbox}/site-https-2604.conf"
    local https_2404="${sandbox}/site-https-2404.conf"

    render_nginx_site_configs "${http_out}" "${https_2604}" "/etc/ssl/certs/test.crt" "/etc/ssl/private/test.key" "1.28.3"
    render_nginx_site_configs "${http_out}" "${https_2404}" "/etc/ssl/certs/test.crt" "/etc/ssl/private/test.key" "1.24.0"

    local https_2604_txt https_2404_txt http_txt
    https_2604_txt="$(< "${https_2604}")"
    https_2404_txt="$(< "${https_2404}")"
    http_txt="$(< "${http_out}")"

    assert_match 'http2 on;' "${https_2604_txt}" \
        "site-https.conf enables 'http2 on;' on Nginx 1.28.3 (Ubuntu 26.04)"
    assert_match 'listen 443 ssl http2;' "${https_2404_txt}" \
        "site-https.conf uses 'listen 443 ssl http2;' on Nginx 1.24.0 (Ubuntu 24.04)"
    # shellcheck disable=SC2016
    assert_match 'proxy_set_header Connection \$connection_upgrade;' "${https_2604_txt}" \
        "site-https.conf uses dynamic \$connection_upgrade header"
    assert_match 'return 444;' "${http_txt}" \
        "site-http.conf drops unknown Host headers with return 444"
    assert_match 'server_name app\.example\.com www\.example\.com;' "${http_txt}" \
        "site-http.conf includes primary and additional domains in server_name"
    # shellcheck disable=SC2016
    assert_match 'return 301 https://\$host\$request_uri;' "${http_txt}" \
        "site-http.conf redirects matched known domains to their own HTTPS host"

    # Security headers template: all 4 HSTS flag combinations (WP-05)
    local headers_out="${sandbox}/security-headers.conf"
    NGINX_HSTS_INCLUDE_SUBDOMAINS="false" NGINX_HSTS_PRELOAD="false" render_security_headers_snippet "${headers_out}"
    local headers_txt
    headers_txt="$(< "${headers_out}")"
    assert_match 'X-XSS-Protection "0"' "${headers_txt}" \
        "security-headers.conf sets X-XSS-Protection to 0"
    assert_match 'Content-Security-Policy' "${headers_txt}" \
        "security-headers.conf includes baseline Content-Security-Policy"
    assert_match 'Strict-Transport-Security "max-age=63072000" always;' "${headers_txt}" \
        "security-headers.conf omits includeSubDomains and preload by default"

    NGINX_HSTS_INCLUDE_SUBDOMAINS="true" NGINX_HSTS_PRELOAD="false" render_security_headers_snippet "${headers_out}"
    assert_match 'Strict-Transport-Security "max-age=63072000; includeSubDomains" always;' "$(< "${headers_out}")" \
        "security-headers.conf enables includeSubDomains only when opted in"

    NGINX_HSTS_INCLUDE_SUBDOMAINS="false" NGINX_HSTS_PRELOAD="true" render_security_headers_snippet "${headers_out}"
    assert_match 'Strict-Transport-Security "max-age=63072000; preload" always;' "$(< "${headers_out}")" \
        "security-headers.conf enables preload only when opted in"

    NGINX_HSTS_INCLUDE_SUBDOMAINS="true" NGINX_HSTS_PRELOAD="true" render_security_headers_snippet "${headers_out}"
    assert_match 'Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;' "$(< "${headers_out}")" \
        "security-headers.conf enables both includeSubDomains and preload when both opted in"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    test_phase2_ssh_dropin_and_sanitization
    test_restic_backup_template_error_handling
    test_fail2ban_and_nginx_templates
    echo ""
    echo "Template Rendering Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
