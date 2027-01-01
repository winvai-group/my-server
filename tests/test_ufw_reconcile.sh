#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_ufw_reconcile.sh
# Purpose: Unit tests for WP-03 non-destructive UFW reconcile mode, extra
#          TCP/UDP port validation, and strict-reset confirmation guard.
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
# shellcheck source=lib/phase3_perimeter.sh
source "${REPO_ROOT}/lib/phase3_perimeter.sh"

run_ufw_reconcile_tests() {
    echo "=== Running WP-03 UFW Reconcile & Extra Ports Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local base_conf="${sandbox}/ufw_test.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" --output "${base_conf}" > /dev/null

    # 1. strict-reset without UFW_ALLOW_DESTRUCTIVE_RESET=true fails with EXIT_ERR_CONFIG (2)
    local rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        UFW_MODE="strict-reset"
        UFW_ALLOW_DESTRUCTIVE_RESET="false"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "${EXIT_ERR_CONFIG}" "${rc}" "strict-reset without destructive confirm fails with EXIT_ERR_CONFIG (2)"

    # 2. strict-reset WITH UFW_ALLOW_DESTRUCTIVE_RESET=true passes validate_config
    rc=0
    (
        load_config "${base_conf}" > /dev/null 2>&1
        UFW_MODE="strict-reset"
        UFW_ALLOW_DESTRUCTIVE_RESET="true"
        validate_config > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "strict-reset with UFW_ALLOW_DESTRUCTIVE_RESET=true passes validate_config"

    # 3. Port validation rejects port 22, range containing 22, bad range, duplicate, injection
    local sep=":"
    local bad_port
    for bad_port in "${PORT_SSH_DEFAULT}" "20${sep}25" "9000${sep}8000" "0" "08443" "08080${sep}08090" "70000" "8443 8443" "8443;id"; do
        rc=0
        (validate_ufw_extra_ports "${bad_port}" "UFW_EXTRA_TCP_PORTS" > /dev/null 2>&1) || rc=$?
        assert_equals "${EXIT_ERR_CONFIG}" "${rc}" "validate_ufw_extra_ports rejects '${bad_port}' with EXIT_ERR_CONFIG (2)"
    done

    # Valid extra ports & ranges pass
    local valid_extra="8443 8081${sep}8085"
    rc=0
    (validate_ufw_extra_ports "${valid_extra}" "UFW_EXTRA_TCP_PORTS" > /dev/null 2>&1) || rc=$?
    assert_equals "0" "${rc}" "validate_ufw_extra_ports accepts '${valid_extra}'"

    # 4. reconcile_ufw_rules preserves non-lhs operator rules and deletes only stale lhs: extra-port rules
    local ufw_log="${sandbox}/ufw_calls.log"
    : > "${ufw_log}"
    local mock_bin="${sandbox}/bin"
    mkdir -p "${mock_bin}"
    cat << EOF > "${mock_bin}/ufw"
#!/bin/bash
printf '%s\n' "\$*" >> "\${MOCK_UFW_LOG}"
if [[ "\${1:-}" == "status" && "\${2:-}" == "numbered" ]]; then
    cat << 'RULES'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 8443/tcp                   ALLOW IN    Anywhere                   # preexisting-app
[ 2] 51820/udp                  ALLOW IN    Anywhere                   # preexisting-wg
[ 3] 9090/tcp                   ALLOW IN    Anywhere                   # lhs: extra-port
[ 4] 9443/tcp                   ALLOW IN    Anywhere                   # lhs: extra-port
[ 5] 9090/tcp (v6)              ALLOW IN    Anywhere (v6)              # lhs: extra-port
[ 6] 8081${sep}8085/tcp (v6)         ALLOW IN    Anywhere (v6)              # lhs: extra-port
RULES
fi
exit 0
EOF
    chmod +x "${mock_bin}/ufw"

    local orig_path="${PATH}"
    (
        PATH="${mock_bin}:${orig_path}"
        export MOCK_UFW_LOG="${ufw_log}"
        TARGET_SSH_PORT=2222
        UFW_EXTRA_TCP_PORTS="9443"
        UFW_EXTRA_UDP_PORTS="51821"
        reconcile_ufw_rules > /dev/null 2>&1
    )
    local calls
    calls="$(< "${ufw_log}")"
    if grep -q -- '--force reset' <<< "${calls}"; then
        log_test_fail "reconcile_ufw_rules does NOT call ufw --force reset" "Unexpected reset call"
    else
        log_test_pass "reconcile_ufw_rules does NOT call ufw --force reset"
    fi
    assert_match '--force delete 6' "${calls}" "reconcile_ufw_rules deletes stale IPv6 range rule #6 (8081${sep}8085/tcp (v6))"
    assert_match '--force delete 5' "${calls}" "reconcile_ufw_rules deletes stale IPv6 rule #5 (9090/tcp (v6))"
    assert_match '--force delete 3' "${calls}" "reconcile_ufw_rules deletes stale lhs: extra-port rule #3 (9090/tcp)"
    if grep -qE -- '--force delete (1|2|4)\b' <<< "${calls}"; then
        log_test_fail "reconcile_ufw_rules preserves operator rules #1/#2 and active managed rule #4" "Unexpected delete in: ${calls}"
    else
        log_test_pass "reconcile_ufw_rules preserves operator rules #1/#2 and active managed rule #4"
    fi
    assert_match 'allow 9443/tcp comment lhs: extra-port' "${calls}" "reconcile_ufw_rules ensures configured TCP extra port"
    assert_match 'allow 51821/udp comment lhs: extra-port' "${calls}" "reconcile_ufw_rules ensures configured UDP extra port"
    assert_match 'limit 2222/tcp comment lhs: Hardened SSH rate-limited' "${calls}" "reconcile_ufw_rules tags SSH rule with lhs:"

    # 5. Pre-existing non-lhs: operator rule matching a configured extra port is NOT overwritten
    : > "${ufw_log}"
    (
        PATH="${mock_bin}:${orig_path}"
        export MOCK_UFW_LOG="${ufw_log}"
        TARGET_SSH_PORT=2222
        UFW_EXTRA_TCP_PORTS="8443 9443"
        UFW_EXTRA_UDP_PORTS="51820"
        reconcile_ufw_rules > /dev/null 2>&1
    )
    calls="$(< "${ufw_log}")"
    if grep -q 'allow 8443/tcp comment lhs: extra-port' <<< "${calls}"; then
        log_test_fail "reconcile_ufw_rules preserves operator comment on pre-existing 8443/tcp" "Overwrote comment: ${calls}"
    else
        log_test_pass "reconcile_ufw_rules preserves operator comment on pre-existing 8443/tcp"
    fi
    if grep -q 'allow 51820/udp comment lhs: extra-port' <<< "${calls}"; then
        log_test_fail "reconcile_ufw_rules preserves operator comment on pre-existing 51820/udp" "Overwrote comment: ${calls}"
    else
        log_test_pass "reconcile_ufw_rules preserves operator comment on pre-existing 51820/udp"
    fi
    assert_match 'allow 9443/tcp comment lhs: extra-port' "${calls}" "reconcile_ufw_rules still applies non-overlapping extra port 9443/tcp"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_ufw_reconcile_tests
    echo ""
    echo "UFW Reconcile Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
