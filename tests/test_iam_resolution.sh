#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_iam_resolution.sh
# Purpose: Unit tests for TARGET_ADMIN_USER dynamic resolution logic.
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

run_iam_tests() {
    echo "=== Running TARGET_ADMIN_USER IAM Resolution Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    trap 'cleanup_test_sandbox "${sandbox}"' EXIT

    # Scenario 1: Only root user present on clean Ubuntu host
    local passwd_clean_root="${sandbox}/passwd_clean"
    cat << 'EOF' > "${passwd_clean_root}"
root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/usr/sbin/nologin
daemon:x:2:2:daemon:/sbin:/usr/sbin/nologin
sshd:x:100:65534::/run/sshd:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="root"
    resolve_target_admin_user "${passwd_clean_root}"
    assert_equals "secadmin" "${TARGET_ADMIN_USER}" \
        "Single root user: TARGET_ADMIN_USER resolves to 'secadmin'"

    # Scenario 1b: Single root user with custom/empty prior TARGET_ADMIN_USER
    TARGET_ADMIN_USER="customadmin"
    INITIAL_USER=""
    resolve_target_admin_user "${passwd_clean_root}"
    assert_equals "secadmin" "${TARGET_ADMIN_USER}" \
        "Single root user invariant: strictly enforces 'secadmin'"

    # Scenario 2: Existing non-root user present (e.g. VMware Ubuntu 24.04 with test-u2404)
    local passwd_with_user="${sandbox}/passwd_ubuntu2404"
    cat << 'EOF' > "${passwd_with_user}"
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
test-u2404:x:1000:1000:test-u2404:/home/test-u2404:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="test-u2404"
    resolve_target_admin_user "${passwd_with_user}"
    assert_equals "test-u2404" "${TARGET_ADMIN_USER}" \
        "Existing test-u2404 user: retains 'test-u2404', avoids creating secadmin"

    # Scenario 3: Repeat run after hardening where secadmin was created
    local passwd_hardened_secadmin="${sandbox}/passwd_hardened"
    cat << 'EOF' > "${passwd_hardened_secadmin}"
root:x:0:0:root:/root:/bin/bash
secadmin:x:1000:1000:secadmin:/home/secadmin:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="secadmin"
    resolve_target_admin_user "${passwd_hardened_secadmin}"
    assert_equals "secadmin" "${TARGET_ADMIN_USER}" \
        "Repeat run with existing secadmin: retains 'secadmin'"

    # Scenario 4: Multiple non-root users where INITIAL_USER matches secondary account
    local passwd_multi_user="${sandbox}/passwd_multi"
    cat << 'EOF' > "${passwd_multi_user}"
root:x:0:0:root:/root:/bin/bash
cloud-user:x:1000:1000:cloud-user:/home/cloud-user:/bin/bash
deployer:x:1001:1001:deployer:/home/deployer:/bin/bash
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="deployer"
    resolve_target_admin_user "${passwd_multi_user}"
    assert_equals "deployer" "${TARGET_ADMIN_USER}" \
        "Multiple non-root users: picks designated INITIAL_USER 'deployer'"

    # Scenario 5a: Multiple non-root users where INITIAL_USER is root and ALLOW_ADMIN_USER_FALLBACK=false -> MUST fail closed (EXIT_ERR_CONFIG)
    local rc_ambig=0
    (
        TARGET_ADMIN_USER="secadmin"
        INITIAL_USER="root"
        ALLOW_ADMIN_USER_FALLBACK="false"
        resolve_target_admin_user "${passwd_multi_user}" > /dev/null 2>&1
    ) || rc_ambig=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_ambig}" \
        "Multiple non-root users with no match and ALLOW_ADMIN_USER_FALLBACK=false fails closed (EXIT_ERR_CONFIG)"

    # Scenario 5b: Legacy fallback ONLY when ALLOW_ADMIN_USER_FALLBACK=true
    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="root"
    ALLOW_ADMIN_USER_FALLBACK="true"
    resolve_target_admin_user "${passwd_multi_user}"
    assert_equals "cloud-user" "${TARGET_ADMIN_USER}" \
        "Multiple non-root users with ALLOW_ADMIN_USER_FALLBACK=true retains first user 'cloud-user'"
    ALLOW_ADMIN_USER_FALLBACK="false"

    # Scenario 5c: Substring collision ('dev' vs 'devops') MUST NOT false-match
    local passwd_collision="${sandbox}/passwd_collision"
    printf 'root:x:0:0:root:/root:/bin/bash\ndevops:x:1000:1000:devops:/home/devops:/bin/bash\n' > "${passwd_collision}"
    rc_ambig=0
    (
        TARGET_ADMIN_USER="dev"
        INITIAL_USER="root"
        ALLOW_ADMIN_USER_FALLBACK="false"
        resolve_target_admin_user "${passwd_collision}" > /dev/null 2>&1
    ) || rc_ambig=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_ambig}" \
        "Substring collision ('dev' vs 'devops') fails closed instead of false-matching"

    # Scenario 5d: SSH_ALLOWED_USERS validation (must include TARGET_ADMIN_USER, reject root & duplicates)
    local pubkey_tmp="${sandbox}/iam_ssh.pub"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${pubkey_tmp}"
    local ssh_conf="${sandbox}/iam_ssh.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${ssh_conf}" \
        --set "TARGET_ADMIN_SSH_PUBKEY_FILE=${pubkey_tmp}" > /dev/null
    local rc_ssh=0
    (load_config "${ssh_conf}" > /dev/null 2>&1 && SSH_ALLOWED_USERS="secadmin opsadmin" && validate_config > /dev/null 2>&1) || rc_ssh=$?
    assert_equals "0" "${rc_ssh}" "validate_config accepts SSH_ALLOWED_USERS containing TARGET_ADMIN_USER"
    rc_ssh=0
    (load_config "${ssh_conf}" > /dev/null 2>&1 && SSH_ALLOWED_USERS="opsadmin" && validate_config > /dev/null 2>&1) || rc_ssh=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_ssh}" "validate_config rejects SSH_ALLOWED_USERS missing TARGET_ADMIN_USER"
    rc_ssh=0
    (load_config "${ssh_conf}" > /dev/null 2>&1 && SSH_ALLOWED_USERS="secadmin root" && validate_config > /dev/null 2>&1) || rc_ssh=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_ssh}" "validate_config rejects 'root' in SSH_ALLOWED_USERS"
    rc_ssh=0
    (load_config "${ssh_conf}" > /dev/null 2>&1 && SSH_ALLOWED_USERS="secadmin secadmin" && validate_config > /dev/null 2>&1) || rc_ssh=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_ssh}" "validate_config rejects duplicates in SSH_ALLOWED_USERS"

    # Scenario 6: Verify get_user_home without eval
    local root_home
    root_home="$(get_user_home "root")"
    assert_equals "/root" "${root_home}" \
        "get_user_home: correctly resolves '/root' for user 'root' without eval"

    local missing_home_exit=0
    get_user_home "non_existent_user_99999" > /dev/null 2>&1 || missing_home_exit=$?
    assert_equals 1 "${missing_home_exit}" \
        "get_user_home: correctly returns exit code 1 for non-existent user"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

run_sudo_anti_lockout_tests() {
    echo "=== Running Sudo Anti-Lockout & Password Hash Validation Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}"
    local chpasswd_trace="${sandbox}/chpasswd_stdin.log"

    cat << 'EOF' > "${mock_bin}/passwd"
#!/bin/bash
if [[ "${1:-}" == "-S" ]]; then
    echo "${2:-secadmin} ${MOCK_PASSWD_STATUS:-L} 2026-12-01 0 99999 7 -1"
    exit 0
fi
exit 1
EOF
    chmod +x "${mock_bin}/passwd"

    cat << 'EOF' > "${mock_bin}/chpasswd"
#!/bin/bash
if [[ "${1:-}" == "-e" ]]; then
    cat > "${MOCK_CHPASSWD_TRACE}"
    exit 0
fi
exit 1
EOF
    chmod +x "${mock_bin}/chpasswd"

    # Case 1: Locked password ('L') + ALLOW_PASSWORDLESS_SUDO=false -> MUST abort
    local rc=0
    local output=""
    output="$(
        PATH="${mock_bin}:${PATH}" MOCK_PASSWD_STATUS="L" \
            bash -c "source '${REPO_ROOT}/lib/phase1_iam.sh'; ensure_sudo_anti_lockout secadmin false" 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" \
        "ensure_sudo_anti_lockout aborts when status is 'L' and ALLOW_PASSWORDLESS_SUDO=false"
    assert_match "TARGET_ADMIN_PASSWORD_HASH" "${output}" \
        "Anti-lockout error instructs operator about TARGET_ADMIN_PASSWORD_HASH"

    # Case 2: Empty password ('NP') + ALLOW_PASSWORDLESS_SUDO=false -> MUST abort
    rc=0
    output="$(
        PATH="${mock_bin}:${PATH}" MOCK_PASSWD_STATUS="NP" \
            bash -c "source '${REPO_ROOT}/lib/phase1_iam.sh'; ensure_sudo_anti_lockout secadmin false" 2>&1
    )" || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" \
        "ensure_sudo_anti_lockout aborts when status is 'NP' and ALLOW_PASSWORDLESS_SUDO=false"

    # Case 3: Usable password ('P') + ALLOW_PASSWORDLESS_SUDO=false -> passes
    rc=0
    PATH="${mock_bin}:${PATH}" MOCK_PASSWD_STATUS="P" \
        bash -c "source '${REPO_ROOT}/lib/phase1_iam.sh'; ensure_sudo_anti_lockout secadmin false" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" \
        "ensure_sudo_anti_lockout passes when password status is 'P'"

    # Case 4: Locked password ('L') + ALLOW_PASSWORDLESS_SUDO=true -> passes
    rc=0
    PATH="${mock_bin}:${PATH}" MOCK_PASSWD_STATUS="L" \
        bash -c "source '${REPO_ROOT}/lib/phase1_iam.sh'; ensure_sudo_anti_lockout secadmin true" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" \
        "ensure_sudo_anti_lockout passes when ALLOW_PASSWORDLESS_SUDO=true"

    # Case 4b: passwd -S failure / empty status + ALLOW_PASSWORDLESS_SUDO=false -> MUST abort
    cat << 'EOF' > "${mock_bin}/passwd_fail"
#!/bin/bash
exit 1
EOF
    chmod +x "${mock_bin}/passwd_fail"
    local orig_passwd="${mock_bin}/passwd"
    mv "${orig_passwd}" "${mock_bin}/passwd_ok"
    cp "${mock_bin}/passwd_fail" "${orig_passwd}"
    rc=0
    output="$(
        PATH="${mock_bin}:${PATH}" \
            bash -c "source '${REPO_ROOT}/lib/phase1_iam.sh'; ensure_sudo_anti_lockout secadmin false" 2>&1
    )" || rc=$?
    mv "${mock_bin}/passwd_ok" "${orig_passwd}"
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" \
        "ensure_sudo_anti_lockout aborts when passwd -S fails or returns empty status"

    # Case 5: apply_target_admin_password_hash passes user:hash via chpasswd -e without logging hash
    local dummy_sha512_hash="\$6\$testsalt\$abcdefghijklmnop"
    : > "${chpasswd_trace}"
    output="$(
        PATH="${mock_bin}:${PATH}" MOCK_CHPASSWD_TRACE="${chpasswd_trace}" \
            apply_target_admin_password_hash "secadmin" "${dummy_sha512_hash}" 2>&1
    )"
    assert_equals "secadmin:${dummy_sha512_hash}" "$(< "${chpasswd_trace}")" \
        "apply_target_admin_password_hash feeds user:hash to chpasswd -e"
    if grep -Fq "${dummy_sha512_hash}" <<< "${output}"; then
        log_test_fail "apply_target_admin_password_hash does not echo hash to logs" "Hash leaked in log output"
    else
        log_test_pass "apply_target_admin_password_hash does not echo hash to logs"
    fi

    # Case 6: validate_config accepts $6$ and $y$ hashes and rejects plaintext / weak hashes
    local pubkey_file="${sandbox}/test_key.pub"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${pubkey_file}"

    local base_conf="${sandbox}/test_hash.conf"
    cp "${REPO_ROOT}/config/server.conf.example" "${base_conf}"
    chmod "${PERM_SECURE_CONFIG}" "${base_conf}"
    printf '\nTARGET_ADMIN_SSH_PUBKEY_FILE="%s"\n' "${pubkey_file}" >> "${base_conf}"

    # Valid $6$ hash
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH="\$6\$testsalt\$abcdefghijklmnop"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "validate_config accepts valid SHA-512 (\$6\$) password hash"

    # Valid $6$ hash with rounds
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH="\$6\$rounds=5000\$testsalt\$abcdefghijklmnop"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "validate_config accepts valid SHA-512 (\$6\$rounds=...) password hash"

    # Valid $y$ hash
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH="\$y\$j9T\$testsalt\$abcdefghijklmnop"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "validate_config accepts valid yescrypt (\$y\$) password hash"

    # Invalid malformed $6$ hash missing salt/hash separator
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH="\$6\$incomplete"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "validate_config rejects malformed \$6\$ hash missing salt/digest separator"

    # Invalid plaintext password
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH='plaintext-not-a-hash'
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "validate_config rejects plaintext TARGET_ADMIN_PASSWORD_HASH"

    # Invalid MD5 ($1$) hash
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        TARGET_ADMIN_PASSWORD_HASH="\$1\$weakmd5\$abcdefghijklmnop"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "validate_config rejects legacy MD5 (\$1\$) TARGET_ADMIN_PASSWORD_HASH"

    # Case 7: cleanup_phase1_policy_rc removes temporary file only when created=true
    local fake_policy_rc="${sandbox}/policy-rc.d"
    touch "${fake_policy_rc}"
    _PHASE1_POLICY_RC_FILE="${fake_policy_rc}"
    _PHASE1_POLICY_RC_CREATED=false
    cleanup_phase1_policy_rc
    assert_equals "true" "$([[ -f "${fake_policy_rc}" ]] && echo true || echo false)" \
        "cleanup_phase1_policy_rc leaves file intact when _PHASE1_POLICY_RC_CREATED=false"
    _PHASE1_POLICY_RC_CREATED=true
    cleanup_phase1_policy_rc
    assert_equals "false" "$([[ -f "${fake_policy_rc}" ]] && echo true || echo false)" \
        "cleanup_phase1_policy_rc removes file when _PHASE1_POLICY_RC_CREATED=true"

    # Case 8: apply_target_admin_password_hash empty hash no-op & chpasswd failure aborts
    rc=0
    apply_target_admin_password_hash "secadmin" "" || rc=$?
    assert_equals "0" "${rc}" "apply_target_admin_password_hash is a no-op when hash is empty"
    cat << 'EOF' > "${mock_bin}/chpasswd"
#!/bin/bash
exit 1
EOF
    chmod +x "${mock_bin}/chpasswd"
    rc=0
    (
        PATH="${mock_bin}:${PATH}" apply_target_admin_password_hash "secadmin" "${dummy_sha512_hash}"
    ) > /dev/null 2>&1 || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "apply_target_admin_password_hash aborts when chpasswd -e fails"

    # Case 9: ensure_sudo_anti_lockout rejects 'LK' status
    rc=0
    (
        PATH="${mock_bin}:${PATH}" MOCK_PASSWD_STATUS="LK" ensure_sudo_anti_lockout "secadmin" "false"
    ) > /dev/null 2>&1 || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "ensure_sudo_anti_lockout aborts when status is 'LK'"

    # Case 10: update_hosts_file rejects empty hostname & creates missing directory/file for short hostname
    rc=0
    (update_hosts_file "${sandbox}/hosts_err" "") > /dev/null 2>&1 || rc=$?
    assert_equals "${EXIT_ERR_EXEC}" "${rc}" "update_hosts_file aborts on empty hostname"
    local nested_hosts="${sandbox}/nested/etc/hosts"
    update_hosts_file "${nested_hosts}" "node1"
    assert_match '127\.0\.1\.1 node1' "$(< "${nested_hosts}")" \
        "update_hosts_file creates missing parent dir/file and writes canonical short hostname"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_iam_tests
    run_sudo_anti_lockout_tests
    echo ""
    echo "IAM Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
