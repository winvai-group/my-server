#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_port_conflict.sh
# Purpose: Unit tests for non-Nginx port ownership detection and conflict guards.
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

run_port_conflict_tests() {
    echo "=== Running Port Conflict Detection Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # Expand sandbox path at registration time so EXIT trap runs cleanly after local scope exits
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local port_alt_xray="8443"
    local port_alt_caddy="4430"
    local port_anon_svc="9000"

    local ss_snapshot="${sandbox}/ss_snapshot.txt"
    cat << EOF > "${ss_snapshot}"
LISTEN 0      4096         0.0.0.0:${PORT_HTTPS}       0.0.0.0:*    users:(("docker-proxy",pid=3412,fd=7))
LISTEN 0      4096            [::]:${PORT_HTTPS}          [::]:*    users:(("docker-proxy",pid=3417,fd=7))
LISTEN 0      511          0.0.0.0:${PORT_HTTP}        0.0.0.0:*    users:(("nginx",pid=5100,fd=6))
LISTEN 0      511             [::]:${PORT_HTTP}           [::]:*    users:(("nginx",pid=5100,fd=7))
LISTEN 0      128          0.0.0.0:${port_alt_xray}      0.0.0.0:*    users:(("xray",pid=4117,fd=9))
LISTEN 0      128          0.0.0.0:${port_alt_caddy}      0.0.0.0:*    users:(("caddy",pid=6200,fd=5))
LISTEN 0      128        127.0.0.1:${port_anon_svc}      0.0.0.0:*
EOF

    # Test 1: Port 443 held by docker-proxy (e.g. amnezia-xray) -> returns 0 with owner name
    local owner_https=""
    local rc_https=0
    owner_https="$(get_external_tcp_port_owner "${PORT_HTTPS}" "${ss_snapshot}")" || rc_https=$?
    assert_equals "0" "${rc_https}" "Port 443 held by docker-proxy returns conflict exit code 0"
    assert_equals "docker-proxy" "${owner_https}" "Port 443 conflict reports process name 'docker-proxy'"

    # Test 2: Port 80 held by nginx itself -> returns 1 (no external conflict)
    local owner_http=""
    local rc_http=0
    owner_http="$(get_external_tcp_port_owner "${PORT_HTTP}" "${ss_snapshot}")" || rc_http=$?
    assert_equals "1" "${rc_http}" "Port 80 held by nginx returns 1 (safe for idempotent reload)"
    assert_equals "" "${owner_http}" "Port 80 held by nginx emits empty conflict owner"

    # Test 3: Free port (e.g. 8080) -> returns 1 (must not false-match 8443 or 4430)
    local rc_free=0
    get_external_tcp_port_owner "${PORT_NGINX_BACKEND_DEFAULT}" "${ss_snapshot}" > /dev/null || rc_free=$?
    assert_equals "1" "${rc_free}" "Unbound backend port 8080 returns 1"

    # Test 4: Boundary check — port 4430/8443 must not false-match port 443 when 443 is free
    local ss_boundary="${sandbox}/ss_boundary.txt"
    cat << EOF > "${ss_boundary}"
LISTEN 0      128          0.0.0.0:${port_alt_xray}      0.0.0.0:*    users:(("xray",pid=4117,fd=9))
LISTEN 0      128          0.0.0.0:${port_alt_caddy}      0.0.0.0:*    users:(("caddy",pid=6200,fd=5))
EOF
    local rc_boundary=0
    get_external_tcp_port_owner "${PORT_HTTPS}" "${ss_boundary}" > /dev/null || rc_boundary=$?
    assert_equals "1" "${rc_boundary}" "Ports 8443/4430 do not false-match port 443"

    # Test 5: Listener without users:(...) metadata still detected as external process
    local owner_anon=""
    local rc_anon=0
    owner_anon="$(get_external_tcp_port_owner "${port_anon_svc}" "${ss_snapshot}")" || rc_anon=$?
    assert_equals "0" "${rc_anon}" "External listener without users metadata returns 0"
    assert_equals "external process" "${owner_anon}" "Anonymous external listener defaults to 'external process'"

    # Test 6: Empty snapshot returns 1
    local ss_empty="${sandbox}/ss_empty.txt"
    : > "${ss_empty}"
    local rc_empty=0
    get_external_tcp_port_owner "${PORT_HTTPS}" "${ss_empty}" > /dev/null || rc_empty=$?
    assert_equals "1" "${rc_empty}" "Empty socket snapshot returns 1"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_port_conflict_tests
    echo ""
    echo "Port Conflict Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
