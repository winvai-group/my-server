#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_phase_and_common_units.sh
# Purpose: Standalone unit tests for lib/common.sh, lib/deploy_profile.sh,
#          lib/deploy_ssh.sh, lib/phase1_iam.sh, lib/phase5_nginx.sh, and
#          lib/phase5_doh_nginx.sh. Intentionally does NOT source
#          tests/framework.sh so lib/common.sh readonly COLOR_* vars load
#          directly under kcov without env -i stripping coverage tracing.
# ==============================================================================
# shellcheck disable=SC2030,SC2031

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${REPO_ROOT}/lib/deploy_ssh.sh"
# shellcheck source=lib/deploy_profile.sh
source "${REPO_ROOT}/lib/deploy_profile.sh"
# shellcheck source=lib/phase1_iam.sh
source "${REPO_ROOT}/lib/phase1_iam.sh"
# shellcheck source=lib/phase5_nginx.sh
source "${REPO_ROOT}/lib/phase5_nginx.sh"
# shellcheck source=lib/phase5_doh_nginx.sh
source "${REPO_ROOT}/lib/phase5_doh_nginx.sh"

T_COUNT=0
T_PASSED=0
T_FAILED=0

pass_t() {
    T_COUNT=$((T_COUNT + 1))
    T_PASSED=$((T_PASSED + 1))
    printf '  [ PASS ] %s\n' "$1"
}

fail_t() {
    T_COUNT=$((T_COUNT + 1))
    T_FAILED=$((T_FAILED + 1))
    printf '  [ FAIL ] %s (%s)\n' "$1" "$2"
}

assert_eq() {
    if [[ "$2" == "$1" ]]; then
        pass_t "$3"
    else
        fail_t "$3" "expected '$1', got '$2'"
    fi
}

assert_nz() {
    if [[ "$1" -ne 0 ]]; then
        pass_t "$2"
    else
        fail_t "$2" "expected non-zero exit, got 0"
    fi
}

SANDBOX="$(mktemp -d /tmp/lhs-phase-units.XXXXXX)"
trap 'rm -rf "${SANDBOX}"' EXIT

echo "=== Testing lib/common.sh validate_config & helpers directly under kcov ==="
bad_cases=(
    "TARGET_SSH_PORT=99999"
    "SSH_PORT=0"
    "INITIAL_SSH_PORT=abc"
    "TARGET_ADMIN_USER="
    "TARGET_ADMIN_USER=root"
    "TARGET_ADMIN_USER=BadUser!"
    "TARGET_SSH_PORT=22"
    "TARGET_SSH_PORT=80"
    "TARGET_SSH_PORT=40000"
    "TARGET_HOSTNAME="
    "PRIMARY_DOMAIN="
    "TARGET_ADMIN_PASSWORD_HASH=plaintext"
    "ALLOW_PASSWORDLESS_SUDO=maybe"
    "SSH_ALLOW_TCP_FORWARDING=invalid"
    "RP_FILTER_MODE=invalid"
    "FAIL2BAN_BANACTION=iptables"
    "FAIL2BAN_ENABLE_NGINX_JAILS=maybe"
    "ENABLE_HOST_NGINX=maybe"
    "ENABLE_IP_FORWARDING=maybe"
    "PROTECT_UFW_APT_PIN=maybe"
    "NGINX_BACKEND_PORT=70000"
    "ENABLE_ACME_CERTBOT=true"
)
idx=0
for kv in "${bad_cases[@]}"; do
    idx=$((idx + 1))
    cfile="${SANDBOX}/bad-${idx}.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" --output "${cfile}" --set "${kv}" > /dev/null
    rc=0
    (
        load_config "${cfile}" > /dev/null 2>&1
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_nz "${rc}" "validate_config rejects ${kv}"
done

# WP-05: ENABLE_ACME_CERTBOT=true with empty ACME_EMAIL fails closed with EXIT_ERR_CONFIG (2)
acme_conf="${SANDBOX}/acme-empty-email.conf"
"${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
    --output "${acme_conf}" \
    --set "ENABLE_ACME_CERTBOT=true" \
    --set "ACME_EMAIL=" > /dev/null
rc=0
(
    load_config "${acme_conf}" > /dev/null 2>&1
    validate_config > /dev/null 2>&1
) || rc=$?
assert_eq "${EXIT_ERR_CONFIG}" "${rc}" "validate_config rejects ENABLE_ACME_CERTBOT=true with empty ACME_EMAIL using EXIT_ERR_CONFIG (2)"

# Valid config including yescrypt hash and boolean alias normalization
ok_conf="${SANDBOX}/ok.conf"
"${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
    --output "${ok_conf}" \
    --set "SSH_ALLOW_TCP_FORWARDING=true" \
    --set "RP_FILTER_MODE=loose" \
    --set "ENABLE_IP_FORWARDING=true" > /dev/null
rc=0
(
    load_config "${ok_conf}" > /dev/null 2>&1
    validate_config > /dev/null 2>&1
    [[ "${SSH_ALLOW_TCP_FORWARDING}" == "yes" ]] || exit 10
) || rc=$?
assert_eq "0" "${rc}" "validate_config normalizes SSH_ALLOW_TCP_FORWARDING=true to yes and accepts valid config"

# append_line_safely helper (ensures missing trailing newline and missing parent dirs)
af="${SANDBOX}/nested/append.txt"
mkdir -p "${SANDBOX}/nested"
printf 'line-one' > "${af}"
append_line_safely "${af}" "line-two"
assert_eq "2" "$(wc -l < "${af}" | tr -d '[:space:]')" "append_line_safely adds trailing newline before appending"
assert_eq "line-one" "$(sed -n '1p' "${af}")" "append_line_safely preserves existing line without concatenation"

echo "=== Testing lib/deploy_ssh.sh & lib/deploy_profile.sh directly under kcov ==="
fake_home="${SANDBOX}/home"
mkdir -p "${fake_home}/.ssh"
chmod 700 "${fake_home}/.ssh"
printf '192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n' > "${fake_home}/.ssh/known_hosts"
printf 'PRIVATE\n' > "${fake_home}/.ssh/id_ed25519"
chmod 600 "${fake_home}/.ssh/id_ed25519" "${fake_home}/.ssh/known_hosts"
rc=0
# shellcheck disable=SC2030,SC2031
(
    HOME="${fake_home}"
    SERVER_IP="192.0.2.10"
    TARGET_SSH_PORT="2222"
    CONNECT_PORT="22"
    INITIAL_SSH_PORT="22"
    CM_SOCK="${SANDBOX}/cm.sock"
    cleanup_stale_hostkeys
    reset_control_socket "root"
    kf="$(resolve_ssh_key_file)"
    [[ -n "${kf}" ]] || exit 10
    opts=()
    append_ssh_extra_opts opts ""
    [[ "${opts[*]}" == *"StrictHostKeyChecking=yes"* ]] || exit 11
    opts2=()
    append_ssh_extra_opts opts2 "-o UserKnownHostsFile=/tmp/kh"
    [[ "${#opts2[@]}" -eq 2 ]] || exit 12
    if probe_tcp_port "127.0.0.1" "1" "1"; then exit 13; fi
    CONNECT_USER="secadmin"
    INITIAL_AUTH_METHOD="key"
    INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
    IS_REPEAT_RUN="true"
    REPEAT_DETECTION_REASON="unit-test"
    log_connection_profile_summary > /dev/null 2>&1
    IS_REPEAT_RUN="false"
    log_connection_profile_summary > /dev/null 2>&1
) || rc=$?
assert_eq "0" "${rc}" "deploy_ssh.sh & deploy_profile.sh helpers execute cleanly"

echo "=== Testing lib/phase1_iam.sh, lib/phase5_nginx.sh & lib/phase5_doh_nginx.sh helpers ==="
escaped="$(escape_sed_replacement 'a\b&c|d')"
assert_eq 'a\\b\&c\|d' "${escaped}" "escape_sed_replacement escapes backslash, ampersand, and pipe"

# Stub systemctl / chpasswd / passwd / dig in sandbox PATH
STUB_BIN="${SANDBOX}/bin"
mkdir -p "${STUB_BIN}"
cat << 'SH' > "${STUB_BIN}/systemctl"
#!/bin/bash
exit 0
SH
cat << 'SH' > "${STUB_BIN}/chpasswd"
#!/bin/bash
cat > /dev/null
exit 0
SH
cat << 'SH' > "${STUB_BIN}/passwd"
#!/bin/bash
printf '%s %s 01/01/2026\n' "$2" "${FAKE_PW_STATUS:-P}"
SH
cat << 'SH' > "${STUB_BIN}/dig"
#!/bin/bash
if [[ "${FAKE_DIG_RC:-0}" -eq 0 ]]; then
    printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\nexample.com.\t300\tIN\tA\t192.0.2.1\n'
fi
exit "${FAKE_DIG_RC:-0}"
SH
cat << 'SH' > "${STUB_BIN}/sleep"
#!/bin/bash
exit 0
SH
chmod +x "${STUB_BIN}/systemctl" "${STUB_BIN}/chpasswd" "${STUB_BIN}/passwd" "${STUB_BIN}/dig" "${STUB_BIN}/sleep"

OLD_PATH="${PATH}"
rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    disable_host_nginx_service
    apply_target_admin_password_hash "secadmin" ""
    # shellcheck disable=SC2016
    apply_target_admin_password_hash "secadmin" '$6$salt$hash' > /dev/null 2>&1
    ensure_sudo_anti_lockout "secadmin" "true"
    FAKE_PW_STATUS="P" ensure_sudo_anti_lockout "secadmin" "false"
) || rc=$?
assert_eq "0" "${rc}" "phase1_iam/phase5_nginx positive helpers pass with stubbed system commands"

rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    FAKE_PW_STATUS="L" ensure_sudo_anti_lockout "secadmin" "false" > /dev/null 2>&1
) || rc=$?
assert_nz "${rc}" "ensure_sudo_anti_lockout blocks locked password when ALLOW_PASSWORDLESS_SUDO=false"

rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    FAKE_PW_STATUS="NP" ensure_sudo_anti_lockout "secadmin" "false" > /dev/null 2>&1
) || rc=$?
assert_nz "${rc}" "ensure_sudo_anti_lockout blocks empty password when ALLOW_PASSWORDLESS_SUDO=false"

# Cleanup helpers for phase1 & phase5
_PHASE1_POLICY_RC_FILE="${SANDBOX}/policy-rc.d"
printf '#!/bin/sh\nexit 101\n' > "${_PHASE1_POLICY_RC_FILE}"
_PHASE1_POLICY_RC_CREATED=true
cleanup_phase1_policy_rc
if [[ ! -e "${_PHASE1_POLICY_RC_FILE}" ]]; then
    pass_t "cleanup_phase1_policy_rc removes temporary policy-rc.d"
else
    fail_t "cleanup_phase1_policy_rc" "file remained"
fi

_PHASE5_TMP_DOH_DIR="${SANDBOX}/doh-tmp"
mkdir -p "${_PHASE5_TMP_DOH_DIR}"
cleanup_phase5_tmp_doh_dir
if [[ ! -d "${SANDBOX}/doh-tmp" ]]; then
    pass_t "cleanup_phase5_tmp_doh_dir removes temp download dir"
else
    fail_t "cleanup_phase5_tmp_doh_dir" "dir remained"
fi

# verify_and_switch_doh_resolver negative (fail-closed without touching resolv.conf)
rconf="${SANDBOX}/resolv.conf"
printf 'nameserver 9.9.9.9\n' > "${rconf}"
rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    FAKE_DIG_RC=1 verify_and_switch_doh_resolver "${rconf}" > /dev/null 2>&1
) || rc=$?
assert_nz "${rc}" "verify_and_switch_doh_resolver aborts when loopback DoH fails"
assert_eq "nameserver 9.9.9.9" "$(cat "${rconf}")" "verify_and_switch_doh_resolver leaves resolv.conf untouched on failure"

# verify_and_switch_doh_resolver positive (with stubbed detect_wan_interface & apply_doh_egress_ufw_rules)
BACKUP_BASE_DIR="${SANDBOX}/backups"
BACKUP_RUN_DIR=""
mkdir -p "${BACKUP_BASE_DIR}"
rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    detect_wan_interface() { echo "eth0"; }
    apply_doh_egress_ufw_rules() { return 0; }
    FAKE_DIG_RC=0 verify_and_switch_doh_resolver "${rconf}" > /dev/null 2>&1
) || rc=$?
assert_eq "0" "${rc}" "verify_and_switch_doh_resolver switches resolv.conf after DoH succeeds"
if grep -q "nameserver 127.0.0.1" "${rconf}"; then
    pass_t "verify_and_switch_doh_resolver points resolv.conf to loopback DoH"
else
    fail_t "verify_and_switch_doh_resolver points resolv.conf to loopback DoH" "missing loopback nameserver"
fi

# disable_host_nginx_service via configure_nginx_reverse_proxy with ENABLE_HOST_NGINX=false
rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    ENABLE_HOST_NGINX="false"
    NGINX_SITES_ENABLED_DIR="${SANDBOX}/sites-enabled"
    mkdir -p "${NGINX_SITES_ENABLED_DIR}"
    printf 'site\n' > "${NGINX_SITES_ENABLED_DIR}/hardening-http.conf"
    configure_nginx_reverse_proxy > /dev/null 2>&1
    [[ ! -e "${NGINX_SITES_ENABLED_DIR}/hardening-http.conf" ]] || exit 10
) || rc=$?
assert_eq "0" "${rc}" "configure_nginx_reverse_proxy cleans up sites and disables service when ENABLE_HOST_NGINX=false"

echo "=== Testing lib/deploy_ssh.sh & lib/deploy_profile.sh transport & escalation paths ==="
cat << 'SH' > "${STUB_BIN}/ssh"
#!/bin/bash
if [[ "$*" == *"sudo -n true"* ]]; then
    exit "${FAKE_SUDO_N_RC:-0}"
fi
if [[ "$*" == *"sudo -S"* ]]; then
    cat > /dev/null
    exit "${FAKE_SUDO_S_RC:-0}"
fi
if [[ "$*" == *"/etc/passwd"* ]]; then
    printf '%s' "${FAKE_PASSWD_USERS:-}"
    exit 0
fi
exit "${FAKE_SSH_RC:-0}"
SH
cat << 'SH' > "${STUB_BIN}/scp"
#!/bin/bash
exit "${FAKE_SCP_RC:-0}"
SH
cat << 'SH' > "${STUB_BIN}/sshpass"
#!/bin/bash
shift
exec "$@"
SH
chmod +x "${STUB_BIN}/ssh" "${STUB_BIN}/scp" "${STUB_BIN}/sshpass"

# Isolated bin dir without sshpass so ASKPASS_SCRIPT path is also exercised
NO_SSHPASS_BIN="${SANDBOX}/bin-no-sshpass"
mkdir -p "${NO_SSHPASS_BIN}"
ln -s "${STUB_BIN}/ssh" "${NO_SSHPASS_BIN}/ssh"
ln -s "${STUB_BIN}/scp" "${NO_SSHPASS_BIN}/scp"
ln -s "${STUB_BIN}/sleep" "${NO_SSHPASS_BIN}/sleep"
for util in timeout cat mktemp chmod umask rm dirname basename; do
    if command -v "${util}" > /dev/null 2>&1; then
        ln -s "$(command -v "${util}")" "${NO_SSHPASS_BIN}/${util}"
    fi
done

rc=0
# shellcheck disable=SC2030,SC2031
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    HOME="${fake_home}"
    SERVER_IP="192.0.2.10"
    INITIAL_USER="secadmin"
    TARGET_ADMIN_USER="secadmin"
    SSH_USER=""
    INITIAL_SSH_PORT="22"
    SSH_PORT=""
    TARGET_SSH_PORT="2222"
    CONNECT_PORT="2222"
    CONNECT_USER="secadmin"
    CM_SOCK="${SANDBOX}/cm.sock"
    SSH_EXTRA_OPTS=""
    INITIAL_AUTH_METHOD="key"
    IS_REPEAT_RUN="true"
    INITIAL_PASSWORD=""
    SUDO_PASSWORD=""
    ASKPASS_SCRIPT=""

    probe_ssh_key_auth "192.0.2.10" "2222" "secadmin" "${fake_home}/.ssh/id_ed25519"
    setup_auth_wrapper
    run_remote_ssh "uname -srm" > /dev/null
    run_remote_ssh_with_stdin "payload" "true" > /dev/null
    run_remote_scp "${SANDBOX}/ok.conf" "/tmp/ok.conf" > /dev/null

    # Password + sshpass branch
    IS_REPEAT_RUN="false"
    INITIAL_AUTH_METHOD="password"
    INITIAL_PASSWORD="dummy-test-password"
    setup_auth_wrapper
    [[ -n "${ASKPASS_SCRIPT}" && -x "${ASKPASS_SCRIPT}" ]] || exit 21
    # Verify secret is NOT embedded in the askpass script itself
    if grep -q "dummy-test-password" "${ASKPASS_SCRIPT}"; then exit 22; fi
    run_remote_ssh "uname -srm" > /dev/null
    run_remote_scp "${SANDBOX}/ok.conf" "/tmp/ok.conf" > /dev/null
    rm -f "${ASKPASS_SCRIPT}"
) || rc=$?
assert_eq "0" "${rc}" "deploy_ssh.sh exercises key, sshpass, and safe ASKPASS setup cleanly"

rc=0
# shellcheck disable=SC2030,SC2031
(
    export PATH="${NO_SSHPASS_BIN}"
    HOME="${fake_home}"
    SERVER_IP="192.0.2.10"
    CONNECT_PORT="22"
    CONNECT_USER="secadmin"
    CM_SOCK="${SANDBOX}/cm.sock"
    SSH_EXTRA_OPTS=""
    INITIAL_AUTH_METHOD="password"
    INITIAL_PASSWORD="dummy-test-password"
    ASKPASS_SCRIPT="${SANDBOX}/askpass.sh"
    printf '#!/bin/sh\necho ok\n' > "${ASKPASS_SCRIPT}"
    chmod 700 "${ASKPASS_SCRIPT}"
    run_remote_ssh "uname -srm" > /dev/null
    run_remote_scp "${SANDBOX}/ok.conf" "/tmp/ok.conf" > /dev/null
) || rc=$?
assert_eq "0" "${rc}" "deploy_ssh.sh exercises ASKPASS_SCRIPT fallback when sshpass is absent"

rc=0
# shellcheck disable=SC2030,SC2031
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    HOME="${fake_home}"
    SERVER_IP="192.0.2.10"
    INITIAL_USER="root"
    TARGET_ADMIN_USER="secadmin"
    SSH_USER=""
    INITIAL_SSH_PORT="22"
    SSH_PORT=""
    TARGET_SSH_PORT="2222"
    INITIAL_AUTH_METHOD="key"
    CM_SOCK="${SANDBOX}/cm.sock"
    SSH_EXTRA_OPTS=""

    # detect_connection_profile: initial closed, target open -> repeat run
    probe_tcp_port() { [[ "$2" == "2222" ]]; }
    detect_connection_profile > /dev/null 2>&1
    [[ "${IS_REPEAT_RUN}" == "true" && "${CONNECT_PORT}" == "2222" ]] || exit 31

    # detect_connection_profile: both open, key auth succeeds -> repeat run
    SSH_PORT="22"
    INITIAL_AUTH_METHOD="password"
    probe_tcp_port() { return 0; }
    detect_connection_profile > /dev/null 2>&1
    [[ "${IS_REPEAT_RUN}" == "true" && "${CONNECT_USER}" == "secadmin" ]] || exit 32

    # detect_connection_profile: initial provisioning when target closed
    INITIAL_AUTH_METHOD="password"
    probe_tcp_port() { [[ "$2" == "22" ]]; }
    detect_connection_profile > /dev/null 2>&1
    [[ "${IS_REPEAT_RUN}" == "false" ]] || exit 33

    # verify_remote_connectivity direct success
    verify_remote_connectivity > /dev/null 2>&1

    # resolve_remote_admin_account (non-root retained, root with 0 users, root with existing user)
    CONNECT_USER="opsadmin"
    resolve_remote_admin_account > /dev/null 2>&1
    [[ "${TARGET_ADMIN_USER}" == "opsadmin" ]] || exit 34
    CONNECT_USER="root"
    FAKE_PASSWD_USERS="" resolve_remote_admin_account > /dev/null 2>&1
    [[ -n "${TARGET_ADMIN_USER}" ]] || exit 35
    FAKE_PASSWD_USERS=$'alice\nsecadmin\n' TARGET_ADMIN_USER="secadmin" resolve_remote_admin_account > /dev/null 2>&1
    [[ "${TARGET_ADMIN_USER}" == "secadmin" ]] || exit 36

    # resolve_remote_privilege_escalation: root -> none, sudo_nopasswd, sudo_password
    CONNECT_USER="root"
    resolve_remote_privilege_escalation > /dev/null 2>&1
    [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "none" ]] || exit 37
    CONNECT_USER="secadmin"
    FAKE_SUDO_N_RC=0 resolve_remote_privilege_escalation > /dev/null 2>&1
    [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_nopasswd" ]] || exit 38
    SUDO_PASSWORD="" INITIAL_PASSWORD="" FAKE_SUDO_N_RC=1 FAKE_SUDO_S_RC=0 \
        resolve_remote_privilege_escalation <<< "piped-sudo-pass" > /dev/null 2>&1
    [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]] || exit 39
) || rc=$?
assert_eq "0" "${rc}" "deploy_profile.sh detection, admin resolution & privilege escalation paths pass"

rc=0
(
    export PATH="${STUB_BIN}:${OLD_PATH}"
    HOME="${fake_home}"
    SERVER_IP="192.0.2.10"
    CONNECT_USER="secadmin"
    CONNECT_PORT="2222"
    INITIAL_AUTH_METHOD="key"
    SUDO_PASSWORD=""
    INITIAL_PASSWORD=""
    FAKE_SUDO_N_RC=1 resolve_remote_privilege_escalation < /dev/null > /dev/null 2>&1
) || rc=$?
assert_nz "${rc}" "resolve_remote_privilege_escalation fails closed on empty non-TTY sudo password"

echo ""
echo "Phase & Common Unit Tests Completed: ${T_PASSED}/${T_COUNT} passed."
((T_FAILED == 0)) || exit 1
