#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_security_modules.sh
# Purpose: Behavioral & error-path unit tests for security-critical modules:
#          phase1_iam, phase2_ssh, phase3_perimeter, phase4_kernel,
#          phase5_nginx, phase5_doh_nginx, phase6_audit, deploy_ssh, and common.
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
# shellcheck source=lib/phase1_iam.sh
source "${REPO_ROOT}/lib/phase1_iam.sh"
# shellcheck source=lib/phase2_ssh.sh
source "${REPO_ROOT}/lib/phase2_ssh.sh"
# shellcheck source=lib/phase3_perimeter.sh
source "${REPO_ROOT}/lib/phase3_perimeter.sh"
# shellcheck source=lib/phase4_kernel.sh
source "${REPO_ROOT}/lib/phase4_kernel.sh"
# shellcheck source=lib/phase5_nginx.sh
source "${REPO_ROOT}/lib/phase5_nginx.sh"
# shellcheck source=lib/phase5_doh_nginx.sh
source "${REPO_ROOT}/lib/phase5_doh_nginx.sh"
# shellcheck source=lib/phase6_audit.sh
source "${REPO_ROOT}/lib/phase6_audit.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${REPO_ROOT}/lib/deploy_ssh.sh"

test_phase1_iam_error_and_success_paths() {
    echo "=== Testing lib/phase1_iam.sh Behavioral & Error Paths ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local trace="${sandbox}/trace.log"
    local rc=0

    # Empty password hash skips chpasswd cleanly
    : > "${trace}"
    (
        # shellcheck disable=SC2317
        chpasswd() { printf 'chpasswd %s\n' "$*" >> "${trace}"; }
        apply_target_admin_password_hash "test-admin" "" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "apply_target_admin_password_hash skips when hash is empty"
    if [[ -s "${trace}" ]]; then
        log_test_fail "apply_target_admin_password_hash does not call chpasswd when empty" "chpasswd was called"
    else
        log_test_pass "apply_target_admin_password_hash does not call chpasswd when empty"
    fi

    # chpasswd -e failure aborts fatally
    rc=0
    (
        # shellcheck disable=SC2317
        chpasswd() { return 1; }
        # shellcheck disable=SC2016
        apply_target_admin_password_hash "test-admin" '$6$salt$hash' > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "apply_target_admin_password_hash aborts when chpasswd -e fails"
    else
        log_test_fail "apply_target_admin_password_hash aborts when chpasswd -e fails" "Expected non-zero exit"
    fi

    # Valid hash invokes chpasswd -e
    : > "${trace}"
    rc=0
    # shellcheck disable=SC2016
    local valid_hash='$6$rounds=5000$testsalt$examplehashedvalue0123456789'
    (
        # shellcheck disable=SC2317
        chpasswd() {
            cat > /dev/null
            printf 'chpasswd %s\n' "$*" >> "${trace}"
        }
        apply_target_admin_password_hash "test-admin" "${valid_hash}" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "apply_target_admin_password_hash invokes chpasswd -e for configured hash"
    assert_match 'chpasswd -e' "$(< "${trace}")" "apply_target_admin_password_hash passes -e to chpasswd"

    # cleanup_phase1_policy_rc removes created policy-rc.d file
    local fake_policy="${sandbox}/policy-rc.d"
    echo "#!/bin/sh" > "${fake_policy}"
    (
        # shellcheck disable=SC2034
        _PHASE1_POLICY_RC_CREATED=true
        # shellcheck disable=SC2034
        _PHASE1_POLICY_RC_FILE="${fake_policy}"
        cleanup_phase1_policy_rc > /dev/null 2>&1
    )
    if [[ ! -e "${fake_policy}" ]]; then
        log_test_pass "cleanup_phase1_policy_rc removes temporary policy-rc.d"
    else
        log_test_fail "cleanup_phase1_policy_rc removes temporary policy-rc.d" "File still exists"
    fi

    # ensure_sudo_anti_lockout allows passwordless sudo without checking passwd
    rc=0
    ensure_sudo_anti_lockout "test-admin" "true" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "ensure_sudo_anti_lockout returns 0 when ALLOW_PASSWORDLESS_SUDO=true"

    # ensure_sudo_anti_lockout rejects locked (L/LK/NP) accounts when passwordless sudo is false
    local locked_state
    for locked_state in L LK NP; do
        rc=0
        (
            # shellcheck disable=SC2317
            passwd() { printf 'test-admin %s 2026-01-01 0 99999 7 -1\n' "${locked_state}"; }
            ensure_sudo_anti_lockout "test-admin" "false" > /dev/null 2>&1
        ) || rc=$?
        if ((rc != 0)); then
            log_test_pass "ensure_sudo_anti_lockout blocks locked/empty passwd status '${locked_state}'"
        else
            log_test_fail "ensure_sudo_anti_lockout blocks locked/empty passwd status '${locked_state}'" "Expected non-zero exit"
        fi
    done

    # ensure_sudo_anti_lockout allows account with active password (P)
    rc=0
    (
        # shellcheck disable=SC2317
        passwd() { printf 'test-admin P 2026-01-01 0 99999 7 -1\n'; }
        ensure_sudo_anti_lockout "test-admin" "false" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "ensure_sudo_anti_lockout allows active password status 'P'"

    cleanup_test_sandbox "${sandbox}"
}

test_phase2_ssh_anti_lockout_errors() {
    echo "=== Testing lib/phase2_ssh.sh Anti-Lockout Error Branches ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local rc=0

    # Empty home dir aborts fatally
    rc=0
    (
        # shellcheck disable=SC2317
        get_user_home() { echo ""; }
        TARGET_ADMIN_USER="ghost-admin"
        run_phase2_ssh > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "run_phase2_ssh aborts when admin home directory cannot be resolved"
    else
        log_test_fail "run_phase2_ssh aborts when admin home directory cannot be resolved" "Expected non-zero exit"
    fi

    # Missing authorized_keys aborts fatally before modifying sshd
    mkdir -p "${sandbox}/home-no-keys/.ssh"
    rc=0
    (
        # shellcheck disable=SC2317
        get_user_home() { echo "${sandbox}/home-no-keys"; }
        TARGET_ADMIN_USER="test-admin"
        run_phase2_ssh > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "run_phase2_ssh aborts when authorized_keys is missing or empty"
    else
        log_test_fail "run_phase2_ssh aborts when authorized_keys is missing or empty" "Expected non-zero exit"
    fi

    # Empty 0-byte authorized_keys also aborts fatally
    : > "${sandbox}/home-no-keys/.ssh/authorized_keys"
    rc=0
    (
        # shellcheck disable=SC2317
        get_user_home() { echo "${sandbox}/home-no-keys"; }
        TARGET_ADMIN_USER="test-admin"
        run_phase2_ssh > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "run_phase2_ssh aborts on 0-byte authorized_keys"
    else
        log_test_fail "run_phase2_ssh aborts on 0-byte authorized_keys" "Expected non-zero exit"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_phase3_perimeter_helpers_and_errors() {
    echo "=== Testing lib/phase3_perimeter.sh Helpers & Reset Failure ==="
    local rc=0

    # should_preserve_doh_egress returns 0 when UFW blocks outbound DNS plaintext
    rc=0
    (
        # shellcheck disable=SC2317
        ufw() { printf '53/udp                     DENY OUT    Anywhere\n'; }
        # shellcheck disable=SC2317
        systemctl() { return 3; }
        should_preserve_doh_egress
    ) || rc=$?
    assert_equals "0" "${rc}" "should_preserve_doh_egress detects active UFW 53/udp DENY OUT rule"

    # should_preserve_doh_egress returns 0 when dnscrypt-proxy is active
    rc=0
    (
        # shellcheck disable=SC2317
        ufw() { printf 'Status: active\n'; }
        # shellcheck disable=SC2317
        systemctl() {
            if [[ "${3:-}" == "dnscrypt-proxy" ]]; then return 0; fi
            return 3
        }
        should_preserve_doh_egress
    ) || rc=$?
    assert_equals "0" "${rc}" "should_preserve_doh_egress detects active dnscrypt-proxy service"

    # should_preserve_doh_egress returns 1 when neither UFW block nor dnscrypt-proxy is active
    rc=0
    (
        # shellcheck disable=SC2317
        ufw() { printf 'Status: active\n'; }
        # shellcheck disable=SC2317
        systemctl() { return 3; }
        should_preserve_doh_egress
    ) || rc=$?
    assert_equals "1" "${rc}" "should_preserve_doh_egress returns 1 when DoH is inactive"

    # run_phase3_perimeter fails closed when ufw --force reset fails
    rc=0
    (
        # shellcheck disable=SC2317
        deploy_ufw_apt_pin() { return 0; }
        # shellcheck disable=SC2317
        should_preserve_doh_egress() { return 1; }
        # shellcheck disable=SC2317
        ufw() { return 1; }
        run_phase3_perimeter > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "run_phase3_perimeter aborts fatally when ufw --force reset fails"
    else
        log_test_fail "run_phase3_perimeter aborts fatally when ufw --force reset fails" "Expected non-zero exit"
    fi
}

test_phase4_kernel_apport_and_coredumps() {
    echo "=== Testing lib/phase4_kernel.sh Apport & Core Dump Hardening ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local apport_file="${sandbox}/apport"
    local limits_file="${sandbox}/limits.d/99-hardening-coredump.conf"
    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}"

    # Mock systemctl so tests never touch real host units
    printf '#!/bin/bash\nexit 0\n' > "${mock_bin}/systemctl"
    chmod +x "${mock_bin}/systemctl"

    # Case 1: existing enabled=1 gets rewritten to enabled=0
    printf 'enabled=1\n# keep comment\n' > "${apport_file}"
    PATH="${mock_bin}:${PATH}" \
        APPORT_DEFAULT_FILE="${apport_file}" \
        COREDUMP_LIMITS_FILE="${limits_file}" \
        BACKUP_BASE_DIR="${sandbox}/backups" \
        disable_apport_and_coredumps > /dev/null 2>&1
    assert_match 'enabled=0' "$(< "${apport_file}")" "disable_apport_and_coredumps switches enabled=1 to enabled=0"
    assert_match '\* hard core 0' "$(< "${limits_file}")" "disable_apport_and_coredumps writes * hard core 0 limit"

    # Case 2: missing enabled= line gets appended safely
    printf '# apport config without toggle\n' > "${apport_file}"
    PATH="${mock_bin}:${PATH}" \
        APPORT_DEFAULT_FILE="${apport_file}" \
        COREDUMP_LIMITS_FILE="${limits_file}" \
        BACKUP_BASE_DIR="${sandbox}/backups" \
        disable_apport_and_coredumps > /dev/null 2>&1
    assert_match 'enabled=0' "$(< "${apport_file}")" "disable_apport_and_coredumps appends enabled=0 when missing"

    cleanup_test_sandbox "${sandbox}"
}

test_phase5_nginx_helpers() {
    echo "=== Testing lib/phase5_nginx.sh Helpers ==="
    local rc=0

    # nginx_supports_http2_directive version boundary checks
    rc=0
    nginx_supports_http2_directive "1.24.0" || rc=$?
    assert_equals "1" "${rc}" "nginx_supports_http2_directive returns 1 for Nginx 1.24.0"

    rc=0
    nginx_supports_http2_directive "1.25.0" || rc=$?
    assert_equals "1" "${rc}" "nginx_supports_http2_directive returns 1 for Nginx 1.25.0"

    rc=0
    nginx_supports_http2_directive "1.25.1" || rc=$?
    assert_equals "0" "${rc}" "nginx_supports_http2_directive returns 0 for Nginx 1.25.1"

    rc=0
    nginx_supports_http2_directive "1.28.3" || rc=$?
    assert_equals "0" "${rc}" "nginx_supports_http2_directive returns 0 for Nginx 1.28.3"

    # build_nginx_catchall_ssl_block renders ssl_reject_handshake on Nginx >= 1.19.4 and fallback on < 1.19.4
    local b_old b_new
    b_old="$(build_nginx_catchall_ssl_block "/tmp/a.crt" "/tmp/a.key" "1.18.0" 2> /dev/null)"
    b_new="$(build_nginx_catchall_ssl_block "/tmp/a.crt" "/tmp/a.key" "1.28.3")"
    assert_match 'return 444;' "${b_old}" "catchall block falls back to certificate + return 444 on Nginx 1.18.0"
    assert_match 'ssl_reject_handshake on;' "${b_new}" "catchall block uses ssl_reject_handshake on Nginx 1.28.3"

    # escape_sed_replacement escapes &, |, and backslash
    local escaped
    escaped="$(escape_sed_replacement 'a&b|c\d')"
    assert_equals 'a\&b\|c\\d' "${escaped}" "escape_sed_replacement escapes &, |, and backslash"

    # disable_host_nginx_service succeeds cleanly with mocked systemctl
    rc=0
    (
        # shellcheck disable=SC2317
        systemctl() { return 0; }
        disable_host_nginx_service > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "disable_host_nginx_service executes cleanly with mocked systemctl"
}

test_phase5_doh_cleanup_and_backup_restore() {
    echo "=== Testing lib/phase5_doh_nginx.sh Cleanup & lib/common.sh Backup/Restore ==="
    local sandbox
    sandbox="$(create_test_sandbox)"

    # cleanup_phase5_tmp_doh_dir removes temp directory safely
    local tmp_doh="${sandbox}/tmp-doh"
    mkdir -p "${tmp_doh}"
    (
        # shellcheck disable=SC2034
        _PHASE5_TMP_DOH_DIR="${tmp_doh}"
        cleanup_phase5_tmp_doh_dir
    )
    if [[ ! -d "${tmp_doh}" ]]; then
        log_test_pass "cleanup_phase5_tmp_doh_dir removes temporary DoH directory"
    else
        log_test_fail "cleanup_phase5_tmp_doh_dir removes temporary DoH directory" "Directory still exists"
    fi

    # verify_and_switch_doh_resolver success path writes loopback resolv.conf & calls apply_doh_egress_ufw_rules
    local fake_resolv="${sandbox}/resolv.conf"
    local egress_trace="${sandbox}/egress.log"
    printf 'nameserver 9.9.9.9\n' > "${fake_resolv}"
    (
        BACKUP_BASE_DIR="${sandbox}/backups"
        BACKUP_RUN_DIR="${sandbox}/backups/doh"
        mkdir -p "${BACKUP_RUN_DIR}"
        # shellcheck disable=SC2317
        dig() { return 0; }
        # shellcheck disable=SC2317
        detect_wan_interface() { echo "eth0"; }
        # shellcheck disable=SC2317
        apply_doh_egress_ufw_rules() { printf 'egress %s\n' "$1" >> "${egress_trace}"; }
        verify_and_switch_doh_resolver "${fake_resolv}" > /dev/null 2>&1
    )
    assert_match "nameserver ${LOOPBACK_IPV4}" "$(< "${fake_resolv}")" "verify_and_switch_doh_resolver switches resolv.conf to loopback DoH"
    assert_match 'egress eth0' "$(< "${egress_trace}")" "verify_and_switch_doh_resolver applies WAN egress block on eth0"

    # verify_and_switch_doh_resolver failure path preserves resolv.conf untouched
    local fail_resolv="${sandbox}/resolv-fail.conf"
    printf 'nameserver 9.9.9.9\n' > "${fail_resolv}"
    local doh_fail_rc=0
    (
        BACKUP_BASE_DIR="${sandbox}/backups"
        # shellcheck disable=SC2317
        dig() { return 1; }
        # shellcheck disable=SC2317
        sleep() { return 0; }
        verify_and_switch_doh_resolver "${fail_resolv}" > /dev/null 2>&1
    ) || doh_fail_rc=$?
    if ((doh_fail_rc != 0)); then
        log_test_pass "verify_and_switch_doh_resolver fails closed when dig fails"
    else
        log_test_fail "verify_and_switch_doh_resolver fails closed when dig fails" "Expected non-zero exit"
    fi
    assert_match 'nameserver 9\.9\.9\.9' "$(< "${fail_resolv}")" "verify_and_switch_doh_resolver leaves resolv.conf untouched on failure"

    # backup_config_file + restore_backup round-trip
    local target="${sandbox}/sample.conf"
    printf 'ORIGINAL=yes\n' > "${target}"
    BACKUP_BASE_DIR="${sandbox}/backups"
    BACKUP_RUN_DIR="${sandbox}/backups/run1"
    mkdir -p "${BACKUP_RUN_DIR}"
    backup_config_file "${target}"
    printf 'MODIFIED=no\n' > "${target}"
    restore_backup "${BACKUP_RUN_DIR}" > /dev/null 2>&1
    assert_equals "ORIGINAL=yes" "$(tr -d '\n' < "${target}")" "restore_backup restores original file content"

    # append_line_safely appends cleanly onto a file without trailing newline
    printf 'NO_NEWLINE' > "${target}"
    append_line_safely "${target}" "APPENDED_FLAG=1"
    local count
    count="$(grep -c '^APPENDED_FLAG=1$' "${target}")"
    assert_equals "1" "${count}" "append_line_safely inserts line cleanly onto file lacking trailing newline"

    cleanup_test_sandbox "${sandbox}"
}

test_deploy_ssh_helpers_and_auth() {
    echo "=== Testing lib/deploy_ssh.sh Helpers, Option Splitting & Auth Wrappers ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local mock_bin="${sandbox}/bin"
    local trace="${sandbox}/ssh_trace.log"
    mkdir -p "${mock_bin}"

    cat << 'EOF' > "${mock_bin}/ssh"
#!/bin/bash
printf 'ssh %s\n' "$*" >> "${MOCK_SSH_TRACE}"
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/scp"
#!/bin/bash
printf 'scp %s\n' "$*" >> "${MOCK_SSH_TRACE}"
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/ssh-keygen"
#!/bin/bash
printf 'keygen %s\n' "$*" >> "${MOCK_SSH_TRACE}"
exit 0
EOF
    chmod +x "${mock_bin}"/*

    # append_ssh_extra_opts splits quoted options cleanly
    local opts=()
    append_ssh_extra_opts opts "-o StrictHostKeyChecking=yes -o UserKnownHostsFile='/tmp/my hosts'"
    assert_equals "4" "${#opts[@]}" "append_ssh_extra_opts parses 4 tokens including quoted path"

    # resolve_ssh_key_file prefers INITIAL_SSH_KEY_PATH when present
    local key_file="${sandbox}/test.key"
    printf 'dummy\n' > "${key_file}"
    local resolved
    resolved="$(INITIAL_SSH_KEY_PATH="${key_file}" resolve_ssh_key_file)"
    assert_equals "${key_file}" "${resolved}" "resolve_ssh_key_file returns existing INITIAL_SSH_KEY_PATH"

    # setup_auth_wrapper skips on repeat run
    local rc=0
    ASKPASS_SCRIPT=""
    IS_REPEAT_RUN="true" INITIAL_AUTH_METHOD="password" setup_auth_wrapper
    assert_equals "" "${ASKPASS_SCRIPT}" "setup_auth_wrapper skips askpass creation on repeat run"

    # setup_auth_wrapper creates mode-0700 askpass script for password auth
    ASKPASS_SCRIPT=""
    IS_REPEAT_RUN="false" INITIAL_USER="test-admin" INITIAL_AUTH_METHOD="password" INITIAL_PASSWORD="pw" SUDO_PASSWORD="" setup_auth_wrapper
    assert_file_exists "${ASKPASS_SCRIPT}" "setup_auth_wrapper creates temporary askpass script"
    local perm
    perm="$(stat -c '%a' "${ASKPASS_SCRIPT}")"
    assert_equals "700" "${perm}" "setup_auth_wrapper sets mode 700 on askpass script"
    rm -f "${ASKPASS_SCRIPT}"

    # cleanup_stale_hostkeys invokes ssh-keygen -R for both ports (hermetic HOME/.ssh/known_hosts)
    local test_port=2222
    local ssh_home="${sandbox}/ssh-home"
    mkdir -p "${ssh_home}/.ssh"
    touch "${ssh_home}/.ssh/known_hosts"
    : > "${trace}"
    HOME="${ssh_home}" PATH="${mock_bin}:${PATH}" MOCK_SSH_TRACE="${trace}" \
        SERVER_IP="203.0.113.10" CONNECT_PORT="${test_port}" INITIAL_SSH_PORT="${PORT_SSH_DEFAULT}" TARGET_SSH_PORT="${test_port}" \
        cleanup_stale_hostkeys > /dev/null 2>&1 || rc=$?
    assert_match 'keygen -R 203\.0\.113\.10' "$(< "${trace}")" "cleanup_stale_hostkeys removes base host key"

    # probe_ssh_key_auth, run_remote_ssh, run_remote_ssh_with_stdin, run_remote_scp invoke ssh/scp
    : > "${trace}"
    PATH="${mock_bin}:${PATH}" MOCK_SSH_TRACE="${trace}" \
        SERVER_IP="203.0.113.10" CONNECT_PORT="${test_port}" CONNECT_USER="test-admin" \
        INITIAL_AUTH_METHOD="key" INITIAL_SSH_KEY_PATH="${key_file}" \
        CM_SOCK="${sandbox}/cm.sock" SSH_EXTRA_OPTS="" \
        probe_ssh_key_auth "203.0.113.10" "${test_port}" "test-admin" "${key_file}"
    PATH="${mock_bin}:${PATH}" MOCK_SSH_TRACE="${trace}" \
        SERVER_IP="203.0.113.10" CONNECT_PORT="${test_port}" CONNECT_USER="test-admin" \
        INITIAL_AUTH_METHOD="key" INITIAL_SSH_KEY_PATH="${key_file}" \
        CM_SOCK="${sandbox}/cm.sock" SSH_EXTRA_OPTS="" \
        run_remote_ssh_with_stdin "hello" "cat" "5"
    PATH="${mock_bin}:${PATH}" MOCK_SSH_TRACE="${trace}" \
        SERVER_IP="203.0.113.10" CONNECT_PORT="${test_port}" CONNECT_USER="test-admin" \
        INITIAL_AUTH_METHOD="key" INITIAL_SSH_KEY_PATH="${key_file}" \
        CM_SOCK="${sandbox}/cm.sock" SSH_EXTRA_OPTS="" \
        run_remote_scp "${key_file}" "/tmp/dst" "5"
    assert_match "ssh -p ${test_port}" "$(< "${trace}")" "probe_ssh_key_auth/run_remote_ssh invokes ssh on target port"
    assert_match "scp -o BatchMode=yes -P ${test_port}" "$(< "${trace}")" "run_remote_scp invokes scp on target port"

    cleanup_test_sandbox "${sandbox}"
}

test_live_verify_and_perimeter_paths() {
    echo "=== Testing verify-live-server.sh Dry-Run & Phase 3/5 Paths ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local rc=0
    local out=""

    # 1. verify-live-server.sh --dry-run renders all 5 probes cleanly
    local live_conf="${sandbox}/live.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${live_conf}" \
        --set "SERVER_IP=203.0.113.55" \
        --set "TARGET_ADMIN_USER=test-admin" \
        --set "TARGET_SSH_PORT=2222" \
        --set "SSH_ALLOW_TCP_FORWARDING=local" > /dev/null 2>&1
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/verify-live-server.sh" --config "${live_conf}" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "verify-live-server.sh --dry-run exits 0"
    assert_match 'SSH_ALLOW_TCP_FORWARDING=local' "${out}" "verify-live-server.sh parses forwarding policy from config"
    assert_match '203\.0\.113\.55' "${out}" "verify-live-server.sh parses SERVER_IP from config"

    # 2. verify-live-server.sh rejects missing config file fail-closed
    rc=0
    "${REPO_ROOT}/.agents/scripts/verify-live-server.sh" --config "${sandbox}/missing.conf" --dry-run > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify-live-server.sh fails closed on missing config"
    else
        log_test_fail "verify-live-server.sh fails closed on missing config" "Expected non-zero exit"
    fi

    # 3. configure_nginx_reverse_proxy disabled mode removes site symlinks and disables nginx
    local fake_sites="${sandbox}/sites-enabled"
    mkdir -p "${fake_sites}"
    touch "${fake_sites}/hardening-http.conf" "${fake_sites}/hardening-https.conf"
    rc=0
    (
        # shellcheck disable=SC2317
        systemctl() { return 0; }
        ENABLE_HOST_NGINX="false" \
            NGINX_SITES_ENABLED_DIR="${fake_sites}" \
            configure_nginx_reverse_proxy > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "configure_nginx_reverse_proxy exits 0 when ENABLE_HOST_NGINX=false"
    if [[ ! -e "${fake_sites}/hardening-http.conf" && ! -e "${fake_sites}/hardening-https.conf" ]]; then
        log_test_pass "configure_nginx_reverse_proxy removes site configs when disabled"
    else
        log_test_fail "configure_nginx_reverse_proxy removes site configs when disabled" "Site files remained"
    fi

    # 4. run_phase3_perimeter mocked full success path with DoH preservation & wildcard socket warning
    local f2b_dir="${sandbox}/etc/fail2ban"
    mkdir -p "${f2b_dir}"
    local trace="${sandbox}/p3.log"
    : > "${trace}"
    rc=0
    (
        # shellcheck disable=SC2317
        deploy_ufw_apt_pin() { return 0; }
        # shellcheck disable=SC2317
        should_preserve_doh_egress() { return 0; }
        # shellcheck disable=SC2317
        apply_doh_egress_ufw_rules() { printf 'doh_egress\n' >> "${trace}"; }
        # shellcheck disable=SC2317
        ufw() {
            printf 'ufw %s\n' "$*" >> "${trace}"
            return 0
        }
        # shellcheck disable=SC2317
        wait_for_apt_lock() { return 0; }
        # shellcheck disable=SC2317
        timeout() { return 0; }
        # shellcheck disable=SC2317
        verify_fail2ban_banaction_ready() { return 0; }
        # shellcheck disable=SC2317
        resolve_fail2ban_nginx_enabled() { echo "false"; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        render_fail2ban_jail_local() { printf '[DEFAULT]\n' > "${f2b_dir}/jail.local"; }
        # shellcheck disable=SC2317
        mkdir() { return 0; }
        # shellcheck disable=SC2317
        touch() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        systemctl() { return 0; }
        # shellcheck disable=SC2317
        ss() {
            printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\n' "${TARGET_SSH_PORT}"
            printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\n' "${NGINX_BACKEND_PORT:-8080}"
        }
        TARGET_SSH_PORT=2222 \
            FAIL2BAN_BANACTION="ufw" \
            run_phase3_perimeter > "${sandbox}/p3.out" 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "run_phase3_perimeter succeeds in mocked full run"
    assert_match 'doh_egress' "$(< "${trace}")" "run_phase3_perimeter re-applies DoH egress block when preserved"
    assert_match '8080' "$(< "${sandbox}/p3.out")" "run_phase3_perimeter warns on unexpected wildcard listener"

    cleanup_test_sandbox "${sandbox}"
}

test_phase2_phase4_phase6_mocked_flows() {
    echo "=== Testing Phase 2/4/6 Anti-Lockout & Fail-Closed Flows ==="
    local sandbox
    sandbox="$(create_test_sandbox)"
    local test_port=2222
    local rc=0

    # 1. phase2_ssh: sshd -t failure triggers restore_backup and aborts fatally
    local home_dir="${sandbox}/p2home"
    mkdir -p "${home_dir}/.ssh"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${home_dir}/.ssh/authorized_keys"
    local restore_marker="${sandbox}/restored"
    rc=0
    (
        # shellcheck disable=SC2317
        get_user_home() { echo "${home_dir}"; }
        # shellcheck disable=SC2317
        mkdir() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        grep() { return 0; }
        # shellcheck disable=SC2317
        sanitize_sshd_directives() { return 0; }
        # shellcheck disable=SC2317
        render_ssh_hardening_dropin() { return 0; }
        # shellcheck disable=SC2317
        sshd() { return 1; }
        # shellcheck disable=SC2317
        restore_backup() { touch "${restore_marker}"; }
        TARGET_ADMIN_USER="test-admin"
        TARGET_SSH_PORT="${test_port}"
        SSH_SOCKET_ACTIVATION="false"
        SSH_SERVICE_NAME="ssh"
        BACKUP_RUN_DIR="${sandbox}/bkp"
        run_phase2_ssh > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)) && [[ -f "${restore_marker}" ]]; then
        log_test_pass "run_phase2_ssh restores backup and aborts when sshd -t fails"
    else
        log_test_fail "run_phase2_ssh restores backup and aborts when sshd -t fails" "rc=${rc}, restored=$([[ -f "${restore_marker}" ]] && echo yes || echo no)"
    fi

    # 2. phase2_ssh: mocked success path with socket migration & UFW pre-open
    local p2_trace="${sandbox}/p2.trace"
    : > "${p2_trace}"
    rc=0
    (
        # shellcheck disable=SC2317
        get_user_home() { echo "${home_dir}"; }
        # shellcheck disable=SC2317
        mkdir() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        grep() {
            local pat="$*"
            if [[ "${pat}" == *"Include"* ]]; then return 0; fi
            if [[ "${pat}" == *"active"* ]]; then return 0; fi
            if [[ "${pat}" == *":${test_port}"* ]]; then return 0; fi
            return 1
        }
        # shellcheck disable=SC2317
        sanitize_sshd_directives() { return 0; }
        # shellcheck disable=SC2317
        render_ssh_hardening_dropin() { return 0; }
        # shellcheck disable=SC2317
        sshd() { return 0; }
        # shellcheck disable=SC2317
        ufw() { printf 'ufw %s\n' "$*" >> "${p2_trace}"; }
        # shellcheck disable=SC2317
        systemctl() { printf 'systemctl %s\n' "$*" >> "${p2_trace}"; }
        # shellcheck disable=SC2317
        sleep() { return 0; }
        # shellcheck disable=SC2317
        ss() { printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\n' "${test_port}"; }
        TARGET_ADMIN_USER="test-admin"
        TARGET_SSH_PORT="${test_port}"
        SSH_SOCKET_ACTIVATION="true"
        SSH_SERVICE_NAME="ssh"
        run_phase2_ssh > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "run_phase2_ssh succeeds in mocked socket-migration run"
    assert_match 'mask ssh\.socket' "$(< "${p2_trace}")" "run_phase2_ssh masks ssh.socket during migration"

    # 3. phase4_kernel: fails closed when fs.suid_dumpable != 0 outside container
    rc=0
    (
        # shellcheck disable=SC2317
        modprobe() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        disable_apport_and_coredumps() { return 0; }
        # shellcheck disable=SC2317
        is_container_env() { return 1; }
        # shellcheck disable=SC2317
        sed() { return 0; }
        # shellcheck disable=SC2317
        sysctl() {
            case "${2:-}" in
                net.ipv4.tcp_syncookies) echo "1" ;;
                fs.suid_dumpable) echo "2" ;;
                *) echo "0" ;;
            esac
        }
        ENABLE_IP_FORWARDING="true"
        RP_FILTER_MODE="auto"
        run_phase4_kernel > /dev/null 2>&1
    ) || rc=$?
    if ((rc != 0)); then
        log_test_pass "run_phase4_kernel fails closed when fs.suid_dumpable != 0 outside container"
    else
        log_test_fail "run_phase4_kernel fails closed when fs.suid_dumpable != 0 outside container" "Expected non-zero exit"
    fi

    # 4. phase4_kernel: succeeds when key sysctls match inside mocked host
    rc=0
    (
        # shellcheck disable=SC2317
        modprobe() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        disable_apport_and_coredumps() { return 0; }
        # shellcheck disable=SC2317
        is_container_env() { return 1; }
        # shellcheck disable=SC2317
        sed() { return 0; }
        # shellcheck disable=SC2317
        sysctl() {
            case "${2:-}" in
                net.ipv4.tcp_syncookies) echo "1" ;;
                fs.suid_dumpable) echo "0" ;;
                fs.protected_fifos) echo "2" ;;
                *) echo "0" ;;
            esac
        }
        ENABLE_IP_FORWARDING="false"
        RP_FILTER_MODE="loose"
        run_phase4_kernel > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "run_phase4_kernel succeeds with valid sysctl readback"

    # 5. phase6_audit: unconfigured Restic disables timer safely
    local p6_trace="${sandbox}/p6.trace"
    : > "${p6_trace}"
    rc=0
    (
        # shellcheck disable=SC2317
        wait_for_apt_lock() { return 0; }
        # shellcheck disable=SC2317
        timeout() { return 0; }
        # shellcheck disable=SC2317
        mkdir() { return 0; }
        # shellcheck disable=SC2317
        backup_config_file() { return 0; }
        # shellcheck disable=SC2317
        cp() { return 0; }
        # shellcheck disable=SC2317
        sed() { return 0; }
        # shellcheck disable=SC2317
        chmod() { return 0; }
        # shellcheck disable=SC2317
        chown() { return 0; }
        # shellcheck disable=SC2317
        augenrules() { return 0; }
        # shellcheck disable=SC2317
        systemctl() { printf 'systemctl %s\n' "$*" >> "${p6_trace}"; }
        JOURNALD_MAX_USE="500M"
        RESTIC_REPOSITORY="s3:https://example.com/bucket"
        BACKUP_RETENTION_DAYS=30
        RESTIC_PASSWORD=""
        run_phase6_audit > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "run_phase6_audit completes cleanly without Restic password"
    assert_match 'disable --now restic-backup\.timer' "$(< "${p6_trace}")" "run_phase6_audit disables restic-backup.timer when unconfigured"

    cleanup_test_sandbox "${sandbox}"
}

main() {
    test_phase1_iam_error_and_success_paths
    test_phase2_ssh_anti_lockout_errors
    test_phase3_perimeter_helpers_and_errors
    test_phase4_kernel_apport_and_coredumps
    test_phase5_nginx_helpers
    test_phase5_doh_cleanup_and_backup_restore
    test_deploy_ssh_helpers_and_auth
    test_live_verify_and_perimeter_paths
    test_phase2_phase4_phase6_mocked_flows

    echo ""
    echo "Security Module Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    if ((TEST_FAILED > 0)); then
        exit 1
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
