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

# Mock implementation of resolve_target_admin_user accepting custom passwd path
resolve_target_admin_user_from_file() {
    local passwd_file="$1"
    local non_root_users=()
    local u uid

    if [[ -f "${passwd_file}" ]]; then
        while IFS=: read -r u _ uid _ _ _ _; do
            if [[ -n "${uid}" && "${uid}" =~ ^[0-9]+$ ]] && (( uid >= 1000 && uid != 65534 )); then
                non_root_users+=("${u}")
            fi
        done < "${passwd_file}"
    fi

    if [[ "${#non_root_users[@]}" -eq 0 ]]; then
        TARGET_ADMIN_USER="${TARGET_ADMIN_USER:-secadmin}"
    else
        if [[ -n "${INITIAL_USER:-}" && "${INITIAL_USER}" != "root" ]] && [[ " ${non_root_users[*]} " =~ [[:space:]]${INITIAL_USER}[[:space:]] ]]; then
            TARGET_ADMIN_USER="${INITIAL_USER}"
        elif [[ -n "${TARGET_ADMIN_USER:-}" ]] && [[ " ${non_root_users[*]} " =~ [[:space:]]${TARGET_ADMIN_USER}[[:space:]] ]]; then
            TARGET_ADMIN_USER="${TARGET_ADMIN_USER}"
        else
            TARGET_ADMIN_USER="${non_root_users[0]}"
        fi
    fi
}

run_iam_tests() {
    echo "=== Running TARGET_ADMIN_USER IAM Resolution Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    trap 'cleanup_test_sandbox "${sandbox}"' EXIT

    # Scenario 1: Only root user present on clean VPS (e.g. adminvps.ru CentOS 9)
    local passwd_clean_root="${sandbox}/passwd_clean"
    cat << 'EOF' > "${passwd_clean_root}"
root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
sshd:x:74:74:Privilege-separated SSH:/usr/share/empty.sshd:/sbin/nologin
nobody:x:65534:65534:Kernel Overflow User:/:/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="root"
    resolve_target_admin_user_from_file "${passwd_clean_root}"
    assert_equals "secadmin" "${TARGET_ADMIN_USER}" \
        "Single root user: TARGET_ADMIN_USER resolves to 'secadmin'"

    # Scenario 2: Existing non-root user present (e.g. VMware Ubuntu 22.04 with test-2204)
    local passwd_with_user="${sandbox}/passwd_ubuntu2204"
    cat << 'EOF' > "${passwd_with_user}"
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
test-2204:x:1000:1000:test-2204:/home/test-2204:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="test-2204"
    resolve_target_admin_user_from_file "${passwd_with_user}"
    assert_equals "test-2204" "${TARGET_ADMIN_USER}" \
        "Existing test-2204 user: retains 'test-2204', avoids creating secadmin"

    # Scenario 3: Repeat run after hardening where secadmin was created
    local passwd_hardened_secadmin="${sandbox}/passwd_hardened"
    cat << 'EOF' > "${passwd_hardened_secadmin}"
root:x:0:0:root:/root:/bin/bash
secadmin:x:1000:1000:secadmin:/home/secadmin:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
EOF

    TARGET_ADMIN_USER="secadmin"
    INITIAL_USER="secadmin"
    resolve_target_admin_user_from_file "${passwd_hardened_secadmin}"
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
    resolve_target_admin_user_from_file "${passwd_multi_user}"
    assert_equals "deployer" "${TARGET_ADMIN_USER}" \
        "Multiple non-root users: picks designated INITIAL_USER 'deployer'"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_iam_tests
    echo ""
    echo "IAM Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    (( TEST_FAILED == 0 )) || exit 1
fi
