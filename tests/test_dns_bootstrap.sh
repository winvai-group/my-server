#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_dns_bootstrap.sh
# Purpose: Unit tests for ensure_functional_dns under strict 'set -u' mode.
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

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_dns_bootstrap_tests
    echo ""
    echo "DNS Bootstrap Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
