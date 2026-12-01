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
    assert_match "LogLevel VERBOSE" "${content}" "00-hardening.conf enforces LogLevel VERBOSE"
    assert_match "KexAlgorithms " "${content}" "00-hardening.conf defines explicit KexAlgorithms"
    assert_match "Ciphers " "${content}" "00-hardening.conf defines explicit Ciphers"
    assert_match "MACs " "${content}" "00-hardening.conf defines explicit MACs"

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

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

test_fail2ban_and_nginx_templates() {
    echo "=== Running Fail2ban & Nginx Template Rendering Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # Fail2ban jail.local.template check
    local jail_rendered="${sandbox}/jail.local"
    sed -e "s|{{FAIL2BAN_BANTIME}}|3600|g" \
        -e "s|{{FAIL2BAN_FINDTIME}}|600|g" \
        -e "s|{{FAIL2BAN_MAXRETRY}}|5|g" \
        -e "s|{{TARGET_SSH_PORT}}|2222|g" \
        -e "s|{{PORT_HTTP}}|80|g" \
        -e "s|{{PORT_HTTPS}}|443|g" \
        -e "s|{{BANACTION}}|ufw|g" \
        "${REPO_ROOT}/templates/fail2ban/jail.local.template" > "${jail_rendered}"

    local nginx_jails
    nginx_jails="$(awk '/^\[nginx-/{flag=1} flag{print}' "${jail_rendered}")"
    if grep -q 'backend[[:space:]]*=[[:space:]]*systemd' <<< "${nginx_jails}"; then
        log_test_fail "Fail2ban Nginx jails do not use systemd backend" "Found backend = systemd in Nginx jails"
    else
        log_test_pass "Fail2ban Nginx jails do not use systemd backend"
    fi
    assert_match 'logpath[[:space:]]*=[[:space:]]*%\(nginx_error_log\)s' "${nginx_jails}" \
        "Fail2ban nginx-http-auth monitors %(nginx_error_log)s"
    assert_match 'logpath[[:space:]]*=[[:space:]]*%\(nginx_access_log\)s' "${nginx_jails}" \
        "Fail2ban nginx-botsearch monitors %(nginx_access_log)s"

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

    # Security headers template
    local headers_out="${sandbox}/security-headers.conf"
    sed -e "s|{{NGINX_HSTS_MAX_AGE}}|63072000|g" \
        "${REPO_ROOT}/templates/nginx/security-headers.conf.template" > "${headers_out}"
    local headers_txt
    headers_txt="$(< "${headers_out}")"
    assert_match 'X-XSS-Protection "0"' "${headers_txt}" \
        "security-headers.conf sets X-XSS-Protection to 0"
    assert_match 'Content-Security-Policy' "${headers_txt}" \
        "security-headers.conf includes baseline Content-Security-Policy"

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
