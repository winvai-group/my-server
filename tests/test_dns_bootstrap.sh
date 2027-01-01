#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_dns_bootstrap.sh
# Purpose: Unit tests for ensure_functional_dns under strict 'set -u' mode.
# ==============================================================================
# shellcheck disable=SC2030,SC2031

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

run_dns_bootstrap_tests() {
    echo "=== Running DNS Bootstrap Fallback Tests (set -u) ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}" "${sandbox}/backups"
    BACKUP_BASE_DIR="${sandbox}/backups"

    cat << 'EOF' > "${mock_bin}/systemctl"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/getent"
#!/bin/bash
exit 1
EOF
    chmod +x "${mock_bin}/systemctl" "${mock_bin}/getent"

    local orig_path="${PATH}"

    # Test 1: Empty DOH_BOOTSTRAP_RESOLVERS under set -u falls back to DEFAULT_BOOTSTRAP_RESOLVERS
    local resolv_empty="${sandbox}/resolv_empty.conf"
    echo "nameserver ${LOOPBACK_IPV4}" > "${resolv_empty}"

    local rc_empty=0
    (
        set -euo pipefail
        PATH="${mock_bin}:${orig_path}"
        export PATH
        DOH_BOOTSTRAP_RESOLVERS=""
        ensure_functional_dns "${resolv_empty}" > /dev/null
    ) || rc_empty=$?

    assert_equals "0" "${rc_empty}" \
        "ensure_functional_dns succeeds under set -u when DOH_BOOTSTRAP_RESOLVERS is empty"
    assert_match "nameserver 9\.9\.9\.9" "$(< "${resolv_empty}")" \
        "Empty DOH_BOOTSTRAP_RESOLVERS writes Quad9 fallback from DEFAULT_BOOTSTRAP_RESOLVERS"
    assert_match "nameserver 1\.1\.1\.1" "$(< "${resolv_empty}")" \
        "Empty DOH_BOOTSTRAP_RESOLVERS writes Cloudflare fallback from DEFAULT_BOOTSTRAP_RESOLVERS"

    # Test 2: Unset DOH_BOOTSTRAP_RESOLVERS under set -u falls back to DEFAULT_BOOTSTRAP_RESOLVERS
    local resolv_unset="${sandbox}/resolv_unset.conf"
    echo "nameserver ${LOOPBACK_IPV4}" > "${resolv_unset}"

    local rc_unset=0
    (
        set -euo pipefail
        PATH="${mock_bin}:${orig_path}"
        export PATH
        unset DOH_BOOTSTRAP_RESOLVERS || true
        ensure_functional_dns "${resolv_unset}" > /dev/null
    ) || rc_unset=$?

    assert_equals "0" "${rc_unset}" \
        "ensure_functional_dns succeeds under set -u when DOH_BOOTSTRAP_RESOLVERS is unset"
    assert_match "nameserver 9\.9\.9\.9" "$(< "${resolv_unset}")" \
        "Unset DOH_BOOTSTRAP_RESOLVERS writes Quad9 fallback from DEFAULT_BOOTSTRAP_RESOLVERS"

    # Test 3: WP-06 verify_dns_resolution rejects exit-0 SERVFAIL/NXDOMAIN/REFUSED and accepts NOERROR+A/AAAA
    local dig_stub="${mock_bin}/dig"
    local rcode
    for rcode in SERVFAIL NXDOMAIN REFUSED; do
        cat << EOF > "${dig_stub}"
#!/bin/bash
printf ';; ->>HEADER<<- opcode: QUERY, status: ${rcode}, id: 42\n'
exit 0
EOF
        chmod +x "${dig_stub}"
        local rc_bad=0
        (
            PATH="${mock_bin}:${orig_path}"
            verify_dns_resolution "${LOOPBACK_IPV4}" "example.com"
        ) || rc_bad=$?
        assert_equals "1" "${rc_bad}" "verify_dns_resolution rejects exit-0 dig with status: ${rcode}"
    done

    # Empty answer with NOERROR must also fail
    cat << 'EOF' > "${dig_stub}"
#!/bin/bash
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 43\n'
exit 0
EOF
    chmod +x "${dig_stub}"
    local rc_empty_ans=0
    (
        PATH="${mock_bin}:${orig_path}"
        verify_dns_resolution "${LOOPBACK_IPV4}" "example.com"
    ) || rc_empty_ans=$?
    assert_equals "1" "${rc_empty_ans}" "verify_dns_resolution rejects NOERROR with empty answer section"

    # Valid NOERROR + A record passes
    cat << 'EOF' > "${dig_stub}"
#!/bin/bash
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 44\nexample.com.\t300\tIN\tA\t192.0.2.10\n'
exit 0
EOF
    chmod +x "${dig_stub}"
    local rc_ok=0
    (
        PATH="${mock_bin}:${orig_path}"
        verify_dns_resolution "${LOOPBACK_IPV4}" "example.com"
    ) || rc_ok=$?
    assert_equals "0" "${rc_ok}" "verify_dns_resolution accepts NOERROR with valid A record"

    # Invalid IPv4 octet (999.999.999.999) and malformed IPv6 (:::) MUST fail
    cat << 'EOF' > "${dig_stub}"
#!/bin/bash
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 45\nexample.com.\t300\tIN\tA\t999.999.999.999\n'
exit 0
EOF
    chmod +x "${dig_stub}"
    local rc_bad_ip=0
    (
        PATH="${mock_bin}:${orig_path}"
        verify_dns_resolution "${LOOPBACK_IPV4}" "example.com"
    ) || rc_bad_ip=$?
    assert_equals "1" "${rc_bad_ip}" "verify_dns_resolution rejects out-of-range IPv4 octets"

    cat << 'EOF' > "${dig_stub}"
#!/bin/bash
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 46\nexample.com.\t300\tIN\tAAAA\t:::\n'
exit 0
EOF
    chmod +x "${dig_stub}"
    rc_bad_ip=0
    (
        PATH="${mock_bin}:${orig_path}"
        verify_dns_resolution "${LOOPBACK_IPV4}" "example.com"
    ) || rc_bad_ip=$?
    assert_equals "1" "${rc_bad_ip}" "verify_dns_resolution rejects malformed IPv6 :::"

    # DNS_SPLIT_DOMAINS rejects CIDR subnet notation
    local pubkey_tmp="${sandbox}/dns_ssh.pub"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${pubkey_tmp}"
    local split_conf="${sandbox}/split_cidr.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${split_conf}" \
        --set "TARGET_ADMIN_SSH_PUBKEY_FILE=${pubkey_tmp}" \
        --set 'DNS_MODE=split-dns' \
        --set 'DNS_SPLIT_DOMAINS=internal.corp:10.0.0.0/24' > /dev/null
    local rc_cidr=0
    (load_config "${split_conf}" > /dev/null 2>&1 && validate_config > /dev/null 2>&1) || rc_cidr=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc_cidr}" "validate_config rejects CIDR in DNS_SPLIT_DOMAINS with EXIT_ERR_CONFIG (2)"

    # insert_dnscrypt_forwarding_rules inserts BEFORE [static] (valid TOML top level)
    # shellcheck source=lib/phase5_doh_nginx.sh
    source "${REPO_ROOT}/lib/phase5_doh_nginx.sh"
    local toml_out="${sandbox}/dnscrypt-proxy.toml"
    cp "${REPO_ROOT}/templates/dnscrypt/dnscrypt-proxy.toml.template" "${toml_out}"
    insert_dnscrypt_forwarding_rules "${toml_out}" "/etc/dnscrypt-proxy/forwarding-rules.txt"
    local fwd_line static_line
    fwd_line="$(grep -n "^forwarding_rules = '/etc/dnscrypt-proxy/forwarding-rules.txt'$" "${toml_out}" | cut -d: -f1)"
    static_line="$(grep -n '^\[static\]$' "${toml_out}" | cut -d: -f1)"
    if [[ -n "${fwd_line}" && -n "${static_line}" && "${fwd_line}" -lt "${static_line}" ]]; then
        log_test_pass "insert_dnscrypt_forwarding_rules places forwarding_rules at TOML top level before [static]"
    else
        log_test_fail "insert_dnscrypt_forwarding_rules places forwarding_rules at TOML top level before [static]" "fwd_line=${fwd_line:-none}, static_line=${static_line:-none}"
    fi

    # Test 4: apply_doh_egress_ufw_rules prunes obsolete lhs: Allow DNS egress rules (descending dual-stack order)
    local ufw_log="${sandbox}/doh_ufw.log"
    : > "${ufw_log}"
    cat << 'EOF' > "${mock_bin}/ufw"
#!/bin/bash
printf '%s\n' "$*" >> "${MOCK_UFW_LOG}"
if [[ "${1:-}" == "status" && "${2:-}" == "numbered" ]]; then
    cat << 'RULES'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 10.0.0.53 53/udp           ALLOW OUT   Anywhere on eth0           # lhs: Allow DNS egress
[ 2] 10.0.0.54 53/udp           ALLOW OUT   Anywhere on eth0           # lhs: Allow DNS egress
[ 3] 10.0.0.54 53/tcp           ALLOW OUT   Anywhere on eth0           # lhs: Allow DNS egress
[ 4] 10.0.0.54 53/udp (v6)      ALLOW OUT   Anywhere (v6) on eth0      # lhs: Allow DNS egress
[ 5] 10.0.0.55 53/udp           ALLOW OUT   Anywhere on eth0           # operator-dns
RULES
fi
exit 0
EOF
    chmod +x "${mock_bin}/ufw"
    (
        PATH="${mock_bin}:${orig_path}"
        export MOCK_UFW_LOG="${ufw_log}"
        ALLOW_DNS_EGRESS_IPS="10.0.0.53"
        DOH_BOOTSTRAP_RESOLVERS="9.9.9.9:${PORT_DNS_PLAINTEXT}"
        ALLOW_CLOUD_DNS_IP=""
        apply_doh_egress_ufw_rules "eth0" > /dev/null 2>&1
    )
    local doh_calls
    doh_calls="$(< "${ufw_log}")"
    local del4_line del3_line del2_line
    del4_line="$(grep -n '^--force delete 4$' <<< "${doh_calls}" | cut -d: -f1 || true)"
    del3_line="$(grep -n '^--force delete 3$' <<< "${doh_calls}" | cut -d: -f1 || true)"
    del2_line="$(grep -n '^--force delete 2$' <<< "${doh_calls}" | cut -d: -f1 || true)"
    if [[ -n "${del4_line}" && -n "${del3_line}" && -n "${del2_line}" && "${del4_line}" -lt "${del3_line}" && "${del3_line}" -lt "${del2_line}" ]]; then
        log_test_pass "apply_doh_egress_ufw_rules deletes stale DNS egress rules (incl. v6) in descending order (4 -> 3 -> 2)"
    else
        log_test_fail "apply_doh_egress_ufw_rules deletes stale DNS egress rules in descending order" "calls=${doh_calls}"
    fi
    if grep -qE '^--force delete (1|5)$' <<< "${doh_calls}"; then
        log_test_fail "apply_doh_egress_ufw_rules keeps active 10.0.0.53 (#1) and operator rule (#5)" "calls=${doh_calls}"
    else
        log_test_pass "apply_doh_egress_ufw_rules keeps active 10.0.0.53 (#1) and operator rule (#5)"
    fi
    assert_match 'insert 1 allow out on eth0 to 10\.0\.0\.53 port 53 proto udp comment lhs: Allow DNS egress' "${doh_calls}" "apply_doh_egress_ufw_rules refreshes active ALLOW_DNS_EGRESS_IPS rule"

    # Test 5: /32 CIDR host notation matches normalized UFW output without redundant deletion
    : > "${ufw_log}"
    (
        PATH="${mock_bin}:${orig_path}"
        export MOCK_UFW_LOG="${ufw_log}"
        ALLOW_DNS_EGRESS_IPS="10.0.0.53/32"
        DOH_BOOTSTRAP_RESOLVERS="9.9.9.9:${PORT_DNS_PLAINTEXT}"
        ALLOW_CLOUD_DNS_IP=""
        apply_doh_egress_ufw_rules "eth0" > /dev/null 2>&1
    )
    doh_calls="$(< "${ufw_log}")"
    if grep -q '^--force delete 1$' <<< "${doh_calls}"; then
        log_test_fail "apply_doh_egress_ufw_rules matches 10.0.0.53/32 against normalized 10.0.0.53" "Unexpected delete #1 in: ${doh_calls}"
    else
        log_test_pass "apply_doh_egress_ufw_rules matches 10.0.0.53/32 against normalized 10.0.0.53"
    fi

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_dns_bootstrap_tests
    echo ""
    echo "DNS Bootstrap Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
