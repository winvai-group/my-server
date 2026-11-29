#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_workflow_matrix.sh
# Purpose: Unit tests for the 8-OS dual-tier matrix, code_tree_hash gatekeeper,
#          and VMware clone/RAM safety guards.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh"
# shellcheck source=.agents/scripts/lib/vmware_ctl.sh
source "${REPO_ROOT}/.agents/scripts/lib/vmware_ctl.sh"

test_eight_os_matrix_definition() {
    echo "=== Running 8-OS Matrix Definition Tests ==="

    assert_equals "8" "${#REQUIRED_OS_TARGETS[@]}" \
        "REQUIRED_OS_TARGETS contains exactly 8 canonical targets"

    local joined=" ${REQUIRED_OS_TARGETS[*]} "
    assert_match " ubuntu-24\.04 " "${joined}" "Matrix includes ubuntu-24.04"
    assert_match " ubuntu-26\.04 " "${joined}" "Matrix includes ubuntu-26.04"
    assert_match " debian-13 " "${joined}" "Matrix includes debian-13"
    assert_match " almalinux-9 " "${joined}" "Matrix includes almalinux-9"
    assert_match " almalinux-10\.3 " "${joined}" "Matrix includes almalinux-10.3"
    assert_match " centos-9-stream " "${joined}" "Matrix includes centos-9-stream"
    assert_match " centos-10-stream " "${joined}" "Matrix includes centos-10-stream"
    assert_match " fedora-45 " "${joined}" "Matrix includes fedora-45"

    if [[ "${joined}" =~ ubuntu-22\.04|debian-11|debian-12 ]]; then
        log_test_fail "Legacy Docker-only distros removed from REQUIRED_OS_TARGETS" "Found legacy distro in ${joined}"
    else
        log_test_pass "Legacy Docker-only distros removed from REQUIRED_OS_TARGETS"
    fi
}

test_dual_tier_gatekeeper_hash() {
    echo "=== Running Dual-Tier Gatekeeper & Tree Hash Tests ==="

    local tree_hash
    tree_hash="$(compute_code_tree_hash "${REPO_ROOT}")"
    assert_match '^[0-9a-f]{64}$' "${tree_hash}" \
        "compute_code_tree_hash outputs a 64-char SHA-256 hex digest"

    local tmp_state
    tmp_state="$(mktemp)"
    local now_utc
    now_utc="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

    # Build a synthetic state JSON where all 8 docker_smoke PASS, but 1 real_host_e2e is PENDING
    python3 - "${tmp_state}" "${tree_hash}" "${now_utc}" << 'PYEOF'
import json
import sys

out_path, tree_hash, now_utc = sys.argv[1:4]
targets = [
    "ubuntu-24.04", "ubuntu-26.04", "debian-13", "almalinux-9",
    "almalinux-10.3", "centos-9-stream", "centos-10-stream", "fedora-45"
]
data = {
    "last_updated": now_utc,
    "commit_sha": "abc1234",
    "code_tree_hash": tree_hash,
    "targets": {}
}
for i, t in enumerate(targets):
    data["targets"][t] = {
        "family": "debian" if "ubuntu" in t or "debian" in t else "rhel",
        "docker_smoke": {"tested": True, "status": "PASS", "code_tree_hash": tree_hash},
        "real_host_e2e": {
            "tested": i != 0,
            "status": "PENDING" if i == 0 else "PASS",
            "code_tree_hash": "" if i == 0 else tree_hash,
        },
    }
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(data, f)
PYEOF

    # Override get_matrix_state_file locally to test isolated state
    get_matrix_state_file() {
        echo "${tmp_state}"
    }

    local rc=0
    verify_all_targets_passed "abc1234" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper blocks when real_host_e2e has PENDING target even if docker_smoke is 8/8 PASS"

    # Mark remaining target PASS with matching hash
    update_os_test_status "ubuntu-24.04" "PASS" "def5678" "Verified on clone-test-u2404ser64b" "real" > /dev/null 2>&1
    rc=0
    verify_all_targets_passed "def5678" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "Gatekeeper clears when both docker_smoke and real_host_e2e are 8/8 PASS for active tree hash"

    # Simulate stale hash on 1 target
    python3 - "${tmp_state}" << 'PYEOF'
import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["fedora-45"]["real_host_e2e"]["code_tree_hash"] = "0" * 64
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "def5678" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects stale code_tree_hash mismatch"

    rm -f "${tmp_state}"
}

test_vmware_safety_guards() {
    echo "=== Running VMware Golden-Template & Path Guard Tests ==="

    local rc=0
    (assert_clone_vm_name "clone-test-u2404ser64b") > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "assert_clone_vm_name permits clone-* VM names"

    rc=0
    (assert_clone_vm_name "test-u2404ser64b") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "assert_clone_vm_name blocks golden template test-* VM names"

    rc=0
    (assert_clone_vm_name "dev-u2604ser64b") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "assert_clone_vm_name blocks golden template dev-* VM names"

    local vmx_path
    vmx_path="$(build_vmx_win_path "C:\\Users\\demo\\Virtual Machines\\" "clone-test-u2404ser64b")"
    assert_equals "C:\\Users\\demo\\Virtual Machines\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" "${vmx_path}" \
        "build_vmx_win_path normalizes trailing backslash and appends .vmx path"

    local dry_out=""
    rc=0
    dry_out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run exits cleanly using example template"
    assert_match "clone-test-cos10ser64b" "${dry_out}" "run-vmware-matrix.sh --dry-run includes centos-10-stream clone"

    # Regression: vm_wait_ssh must emit ONLY IPv4 on stdout (logs go to stderr)
    vm_resolve_reachable_ip() {
        echo "192.0.2.55"
    }
    local resolved_stdout=""
    resolved_stdout="$(vm_wait_ssh "/bin/true" "clone-test-u2404ser64b" "dummy.vmx" "192.0.2.55" "198.51.100.55" "22" "auto" "5" 2> /dev/null)"
    assert_equals "192.0.2.55" "${resolved_stdout}" "vm_wait_ssh stdout emits strictly IPv4 without log lines"
}

main() {
    test_eight_os_matrix_definition
    test_dual_tier_gatekeeper_hash
    test_vmware_safety_guards

    echo ""
    echo "Workflow & Matrix Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
