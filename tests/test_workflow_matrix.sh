#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_workflow_matrix.sh
# Purpose: Unit tests for the Ubuntu LTS (24.04 & 26.04) dual-tier matrix,
#          code_tree_hash gatekeeper, and VMware clone/RAM safety guards.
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

test_ubuntu_lts_matrix_definition() {
    echo "=== Running Ubuntu LTS (24.04 & 26.04) Matrix Definition Tests ==="

    assert_equals "2" "${#REQUIRED_OS_TARGETS[@]}" \
        "REQUIRED_OS_TARGETS contains exactly 2 canonical Ubuntu LTS targets"

    local joined=" ${REQUIRED_OS_TARGETS[*]} "
    assert_match " ubuntu-24\.04 " "${joined}" "Matrix includes ubuntu-24.04"
    assert_match " ubuntu-26\.04 " "${joined}" "Matrix includes ubuntu-26.04"

    if [[ "${joined}" =~ ubuntu-22\.04|debian-|almalinux-|centos-|fedora- ]]; then
        log_test_fail "Non-Ubuntu and legacy distros removed from REQUIRED_OS_TARGETS" "Found unexpected distro in ${joined}"
    else
        log_test_pass "Non-Ubuntu and legacy distros removed from REQUIRED_OS_TARGETS"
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

    # Build a synthetic state JSON where both docker_smoke PASS, but 1 real_host_e2e is PENDING
    python3 - "${tmp_state}" "${tree_hash}" "${now_utc}" << 'PYEOF'
import json
import sys

out_path, tree_hash, now_utc = sys.argv[1:4]
targets = ["ubuntu-24.04", "ubuntu-26.04"]
data = {
    "last_updated": now_utc,
    "commit_sha": "abc1234",
    "code_tree_hash": tree_hash,
    "targets": {}
}
for i, t in enumerate(targets):
    data["targets"][t] = {
        "family": "debian",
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
    assert_equals "1" "${rc}" "Gatekeeper blocks when real_host_e2e has PENDING target even if docker_smoke is 2/2 PASS"

    # Mark remaining target PASS with matching hash
    update_os_test_status "ubuntu-24.04" "PASS" "def5678" "Verified on clone-test-u2404ser64b" "real" > /dev/null 2>&1
    rc=0
    verify_all_targets_passed "def5678" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "Gatekeeper clears when both docker_smoke and real_host_e2e are 2/2 PASS for active tree hash"

    # Simulate stale hash on 1 target
    python3 - "${tmp_state}" << 'PYEOF'
import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["real_host_e2e"]["code_tree_hash"] = "0" * 64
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
    assert_match "clone-test-u2404ser64b" "${dry_out}" "run-vmware-matrix.sh --dry-run includes ubuntu-24.04 clone"
    assert_match "clone-test-u2604ser64b" "${dry_out}" "run-vmware-matrix.sh --dry-run includes ubuntu-26.04 clone"

    local dry_reboot_out=""
    rc=0
    dry_reboot_out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --dry-run --verify-reboot --verify-live --colocated 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --verify-reboot --verify-live --colocated exits cleanly"
    assert_match "colocated=true" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run reflects --colocated mode"
    assert_match "Reboot 'clone-test-u2404ser64b'" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run includes post-reboot verification step"
    assert_match "verify-live-server\.sh" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run includes --verify-live external probe step"

    # Regression: vm_wait_ssh must emit ONLY IPv4 on stdout (logs go to stderr)
    vm_resolve_reachable_ip() {
        echo "192.0.2.55"
    }
    local resolved_stdout=""
    resolved_stdout="$(vm_wait_ssh "/bin/true" "clone-test-u2404ser64b" "dummy.vmx" "192.0.2.55" "198.51.100.55" "22" "auto" "5" 2> /dev/null)"
    assert_equals "192.0.2.55" "${resolved_stdout}" "vm_wait_ssh stdout emits strictly IPv4 without log lines"
}

test_generic_cd_orchestrator() {
    echo "=== Running Server-Agnostic CD Orchestrator Tests ==="

    local cd_script="${REPO_ROOT}/.agents/scripts/run-cd-deploy.sh"
    local example_conf="${REPO_ROOT}/config/server.conf.example"

    local dummy_key_created=false
    if [[ ! -f "${HOME}/.ssh/id_ed25519.pub" ]]; then
        mkdir -p "${HOME}/.ssh"
        chmod 700 "${HOME}/.ssh"
        echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${HOME}/.ssh/id_ed25519.pub"
        chmod 644 "${HOME}/.ssh/id_ed25519.pub"
        dummy_key_created=true
    fi

    # 1. Dry-run with --verify-only and --reset-host-keys flags
    local out=""
    local rc=0
    out="$("${cd_script}" --config "${example_conf}" --verify-only --reset-host-keys --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-cd-deploy.sh --dry-run --verify-only --reset-host-keys exits 0"
    assert_match "deploy\.sh --config .* --verify --reset-host-keys" "${out}" \
        "run-cd-deploy.sh --dry-run previews deploy.sh flags accurately"

    # 1b. Dry-run in full deploy mode previews single deploy.sh invocation (no redundant --verify)
    rc=0
    out="$("${cd_script}" --config "${example_conf}" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-cd-deploy.sh --dry-run full mode exits 0"
    assert_match "Would execute: .*/deploy\.sh --config " "${out}" \
        "run-cd-deploy.sh --dry-run full mode previews deploy.sh command"
    assert_match "Target Admin User[[:space:]]*:[[:space:]]*secadmin" "${out}" \
        "run-cd-deploy.sh --dry-run preserves configured TARGET_ADMIN_USER rather than local workstation user"
    if grep -q "Post-deploy verification:" <<< "${out}"; then
        log_test_fail "run-cd-deploy.sh --dry-run omits redundant post-deploy --verify" "Found redundant Post-deploy verification line"
    else
        log_test_pass "run-cd-deploy.sh --dry-run omits redundant post-deploy --verify"
    fi

    # 1c. Dry-run rejects empty SERVER_IP and invalid TARGET_ADMIN_PASSWORD_HASH
    local bad_ip_conf bad_hash_conf
    bad_ip_conf="$(mktemp --suffix=.conf)"
    bad_hash_conf="$(mktemp --suffix=.conf)"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${bad_ip_conf}" \
        --set SERVER_IP="" > /dev/null
    rc=0
    out="$("${cd_script}" --config "${bad_ip_conf}" --dry-run 2>&1)" || rc=$?
    assert_equals "7" "${rc}" "run-cd-deploy.sh --dry-run rejects empty SERVER_IP"
    assert_match "SERVER_IP cannot be empty" "${out}" "run-cd-deploy.sh --dry-run explains empty SERVER_IP error"

    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${bad_hash_conf}" \
        --set TARGET_ADMIN_PASSWORD_HASH="plaintext-bad" > /dev/null
    rc=0
    out="$("${cd_script}" --config "${bad_hash_conf}" --dry-run 2>&1)" || rc=$?
    assert_equals "7" "${rc}" "run-cd-deploy.sh --dry-run rejects plaintext TARGET_ADMIN_PASSWORD_HASH"
    rm -f "${bad_ip_conf}" "${bad_hash_conf}"

    # 2. Live mode rejects using server.conf.example directly (requires explicit break-glass phrase to skip gatekeeper)
    rc=0
    out="$("${cd_script}" --config "${example_conf}" --skip-gatekeeper --break-glass-confirm I-ACCEPT-UNVERIFIED-CD 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "run-cd-deploy.sh rejects server.conf.example in live mode"
    assert_match "Refusing to use template" "${out}" \
        "run-cd-deploy.sh emits clear error when template is passed for live CD"

    # 3. Live mode rejects missing config file
    rc=0
    out="$("${cd_script}" --config "${REPO_ROOT}/config/nonexistent-cd-test.conf" --skip-gatekeeper --break-glass-confirm I-ACCEPT-UNVERIFIED-CD 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "run-cd-deploy.sh aborts when target *.conf file does not exist"
    rm -f "${REPO_ROOT}/.agents/knowledge/break-glass-audit.log"

    # 4. CD_CONFIG environment variable works with --dry-run
    rc=0
    out="$(CD_CONFIG="${example_conf}" "${cd_script}" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-cd-deploy.sh accepts CD_CONFIG environment variable"

    # 5. Live mode enforces Main Branch Gatekeeper unless --skip-gatekeeper is set
    local tmp_conf
    tmp_conf="$(mktemp --suffix=.conf)"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${tmp_conf}" \
        --set SERVER_IP="203.0.113.10" > /dev/null
    if ! "${REPO_ROOT}/.agents/scripts/gatekeeper-main.sh" --branch main > /dev/null 2>&1; then
        rc=0
        out="$("${cd_script}" --config "${tmp_conf}" 2>&1)" || rc=$?
        assert_equals "2" "${rc}" "run-cd-deploy.sh blocks live CD with EXIT_CODE_GATE_BLOCKED (2) when gatekeeper fails"
        assert_match "Gatekeeper" "${out}" "run-cd-deploy.sh explains gatekeeper block"
    fi
    rm -f "${tmp_conf}"

    if [[ "${dummy_key_created}" == true ]]; then
        rm -f "${HOME}/.ssh/id_ed25519.pub"
    fi
}

main() {
    test_ubuntu_lts_matrix_definition
    test_dual_tier_gatekeeper_hash
    test_vmware_safety_guards
    test_generic_cd_orchestrator

    echo ""
    echo "Workflow & Matrix Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
