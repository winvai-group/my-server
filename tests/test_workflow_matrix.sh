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

    local tmp_repo
    tmp_repo="$(mktemp -d)"
    git -C "${tmp_repo}" init -b develop > /dev/null 2>&1
    git -C "${tmp_repo}" config user.name "Test Runner"
    git -C "${tmp_repo}" config user.email "test@example.invalid"
    git -C "${tmp_repo}" config commit.gpgSign false
    git -C "${tmp_repo}" config tag.gpgSign false
    printf 'all:\n\t@true\n' > "${tmp_repo}/Makefile"
    git -C "${tmp_repo}" add Makefile
    git -C "${tmp_repo}" commit -m "initial" > /dev/null 2>&1
    local prev_sha
    prev_sha="$(git -C "${tmp_repo}" rev-parse HEAD)"
    printf 'all:\n\t@echo v2\n' > "${tmp_repo}/Makefile"
    git -C "${tmp_repo}" add Makefile
    git -C "${tmp_repo}" commit -m "v2" > /dev/null 2>&1
    local tmp_manifest
    tmp_manifest="$(mktemp)"
    python3 - "${tmp_manifest}" << 'PYEOF'
import json
import sys
data = {
    "schema_version": 1,
    "required_profiles": ["standalone-web", "colocated-containers", "vpn-gateway", "vpn-nftables"],
    "profiles": {
        "standalone-web": {"overrides": {"ENABLE_HOST_NGINX": "true", "ENABLE_IP_FORWARDING": "false"}},
        "colocated-containers": {"overrides": {"ENABLE_HOST_NGINX": "false", "ENABLE_IP_FORWARDING": "true", "SSH_ALLOW_TCP_FORWARDING": "local"}},
        "vpn-gateway": {"overrides": {"ENABLE_IP_FORWARDING": "true", "FAIL2BAN_BANACTION": "ufw"}},
        "vpn-nftables": {"overrides": {"ENABLE_IP_FORWARDING": "true", "FAIL2BAN_BANACTION": "nftables-multiport"}},
    },
}
json.dump(data, open(sys.argv[1], "w", encoding="utf-8"))
PYEOF
    mkdir -p "${tmp_repo}/.agents/knowledge" "${tmp_repo}/config"
    cp "${REPO_ROOT}/config/server.conf.example" "${tmp_repo}/config/server.conf.example"
    cp "${tmp_manifest}" "${tmp_repo}/.agents/knowledge/matrix-profiles.json"
    git -C "${tmp_repo}" add .agents/knowledge/matrix-profiles.json
    git -C "${tmp_repo}" commit -m "add manifest" > /dev/null 2>&1
    local head_sha
    head_sha="$(git -C "${tmp_repo}" rev-parse HEAD)"
    local tree_hash
    tree_hash="$(compute_code_tree_hash "${tmp_repo}" "${head_sha}")"
    assert_match '^[0-9a-f]{64}$' "${tree_hash}" \
        "compute_code_tree_hash outputs a 64-char SHA-256 hex digest"

    local tmp_state
    tmp_state="$(mktemp)"
    local now_utc
    now_utc="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

    # Build a synthetic schema v2 state JSON where all 8 docker_smoke PASS, 1 real_host_e2e profile is PENDING
    python3 - "${tmp_state}" "${tree_hash}" "${now_utc}" "${head_sha}" "${prev_sha}" << 'PYEOF'
import json
import sys

out_path, tree_hash, now_utc, head_sha, prev_sha = sys.argv[1:6]
targets = ["ubuntu-24.04", "ubuntu-26.04"]
profiles = ["standalone-web", "colocated-containers", "vpn-gateway", "vpn-nftables"]
data = {
    "schema_version": 2,
    "last_updated": now_utc,
    "commit_sha": prev_sha,
    "code_tree_hash": tree_hash,
    "targets": {},
}
for i, t in enumerate(targets):
    d_profs = {
        pid: {
            "tested": True,
            "status": "PASS",
            "commit_sha": head_sha,
            "attested_by": "docker-runner",
            "code_tree_hash": tree_hash,
        }
        for pid in profiles
    }
    r_profs = {}
    for j, pid in enumerate(profiles):
        is_pending = i == 0 and j == 0
        r_profs[pid] = {
            "tested": not is_pending,
            "status": "PENDING" if is_pending else "PASS",
            "verify_reboot": not is_pending,
            "verify_live": not is_pending,
            "commit_sha": "" if is_pending else head_sha,
            "attested_by": "" if is_pending else "vmware-runner",
            "code_tree_hash": "" if is_pending else tree_hash,
        }
    data["targets"][t] = {
        "family": "debian",
        "docker_smoke": {"tested": True, "status": "PASS", "profiles": d_profs},
        "real_host_e2e": {"tested": i != 0, "status": "PENDING" if i == 0 else "PASS", "profiles": r_profs},
    }
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(data, f)
PYEOF

    # Override get_repo_root & get_matrix_state_file locally to test isolated state & git repo
    get_repo_root() {
        echo "${tmp_repo}"
    }
    get_matrix_state_file() {
        echo "${tmp_state}"
    }

    local rc=0
    verify_all_targets_passed "${prev_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper blocks when real_host_e2e has PENDING profile even if docker_smoke is 8/8 PASS"

    # Mark remaining profile PASS with matching hash, reboot+live=true, and verified runner attestor
    update_os_profile_status "ubuntu-24.04" "standalone-web" "PASS" "${head_sha}" "Verified on clone-test-ubuntu24" "real" "vmware-runner" "true" "true" "${tmp_manifest}" > /dev/null 2>&1
    rc=0
    verify_all_targets_passed "${head_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "Gatekeeper clears when both docker_smoke and real_host_e2e are 8/8 PASS for active tree hash"

    # Simulate spoofed/missing attested_by on 1 profile
    python3 - "${tmp_state}" << 'PYEOF'
import json
import sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["attested_by"] = "manual"
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "${head_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects unverified/spoofed attested_by value"

    # Simulate empty attested_by on 1 profile
    python3 - "${tmp_state}" << 'PYEOF'
import json
import sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["attested_by"] = ""
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "${head_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects empty attested_by value"

    # Restore valid attestor, then simulate per-profile commit_sha mismatch
    python3 - "${tmp_state}" "${prev_sha}" << 'PYEOF'
import json
import sys
p, prev_sha = sys.argv[1:3]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["attested_by"] = "docker-runner"
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["commit_sha"] = prev_sha
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "${head_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects per-target commit_sha mismatch"

    # Restore matching commit_sha, then simulate stale hash on 1 profile
    python3 - "${tmp_state}" "${head_sha}" << 'PYEOF'
import json
import sys
p, head_sha = sys.argv[1:3]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["commit_sha"] = head_sha
d["targets"]["ubuntu-26.04"]["real_host_e2e"]["profiles"]["standalone-web"]["code_tree_hash"] = "0" * 64
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "${head_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects stale code_tree_hash mismatch"

    # Restore valid state attested at head_sha, then add metadata-only commits (VERSION/CHANGELOG)
    python3 - "${tmp_state}" "${tree_hash}" << 'PYEOF'
import json
import sys
p, tree_hash = sys.argv[1:3]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["real_host_e2e"]["profiles"]["standalone-web"]["code_tree_hash"] = tree_hash
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    local next_meta_ver=""
    next_meta_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    printf '%s\n' "${next_meta_ver}" > "${tmp_repo}/VERSION"
    git -C "${tmp_repo}" add VERSION
    git -C "${tmp_repo}" commit -m "chore(release): bump version to ${next_meta_ver}" > /dev/null 2>&1
    local meta_sha
    meta_sha="$(git -C "${tmp_repo}" rev-parse HEAD)"
    rc=0
    verify_all_targets_passed "${meta_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "Gatekeeper accepts metadata-only commit descending from attested commit with identical code tree"

    # Simulate attestation from a non-ancestor side branch with identical code tree
    git -C "${tmp_repo}" checkout -b side "${head_sha}" > /dev/null 2>&1
    printf 'note\n' > "${tmp_repo}/CHANGELOG.md"
    git -C "${tmp_repo}" add CHANGELOG.md
    git -C "${tmp_repo}" commit -m "docs: side branch metadata" > /dev/null 2>&1
    local side_sha
    side_sha="$(git -C "${tmp_repo}" rev-parse HEAD)"
    python3 - "${tmp_state}" "${side_sha}" << 'PYEOF'
import json
import sys
p, side_sha = sys.argv[1:3]
with open(p, "r", encoding="utf-8") as f:
    d = json.load(f)
d["targets"]["ubuntu-26.04"]["docker_smoke"]["profiles"]["standalone-web"]["commit_sha"] = side_sha
with open(p, "w", encoding="utf-8") as f:
    json.dump(d, f)
PYEOF
    rc=0
    verify_all_targets_passed "${meta_sha}" "${tmp_manifest}" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects attestation commit from non-ancestor branch even with identical code tree"

    get_repo_root() {
        echo "${REPO_ROOT}"
    }
    rm -rf "${tmp_repo}" "${tmp_state}" "${tmp_manifest}"
}

test_vmware_safety_guards() {
    echo "=== Running VMware Golden-Template & Path Guard Tests ==="

    local rc=0
    (assert_clone_vm_name "clone-test-ubuntu24") > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "assert_clone_vm_name permits clone-* VM names"

    rc=0
    (assert_clone_vm_name "test-ubuntu24") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "assert_clone_vm_name blocks golden template test-* VM names"

    rc=0
    (assert_clone_vm_name "dev-ubuntu26") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "assert_clone_vm_name blocks golden template dev-* VM names"

    local vmx_path
    vmx_path="$(build_vmx_win_path "C:\\Users\\demo\\Virtual Machines\\" "clone-test-ubuntu24")"
    assert_equals "C:\\Users\\demo\\Virtual Machines\\clone-test-ubuntu24\\clone-test-ubuntu24.vmx" "${vmx_path}" \
        "build_vmx_win_path normalizes trailing backslash and appends .vmx path"

    local tmp_dry_manifest
    tmp_dry_manifest="$(mktemp)"
    python3 - "${tmp_dry_manifest}" << 'PYEOF'
import json
import sys
json.dump({
    "schema_version": 1,
    "required_profiles": ["standalone-web", "colocated-containers", "vpn-gateway", "vpn-nftables"],
    "profiles": {
        "standalone-web": {"overrides": {"ENABLE_HOST_NGINX": "true"}},
        "colocated-containers": {"overrides": {"ENABLE_HOST_NGINX": "false", "SSH_ALLOW_TCP_FORWARDING": "local"}},
        "vpn-gateway": {"overrides": {"ENABLE_IP_FORWARDING": "true"}},
        "vpn-nftables": {"overrides": {"ENABLE_IP_FORWARDING": "true", "FAIL2BAN_BANACTION": "nftables-multiport"}},
    },
}, open(sys.argv[1], "w", encoding="utf-8"))
PYEOF

    local dry_out=""
    rc=0
    dry_out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --config "${REPO_ROOT}/config/vmware-lab.conf.example" --profiles-manifest "${tmp_dry_manifest}" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run exits cleanly using example template"
    assert_match "clone-ubuntu-24\.04" "${dry_out}" "run-vmware-matrix.sh --dry-run includes ubuntu-24.04 clone"
    assert_match "clone-ubuntu-26\.04" "${dry_out}" "run-vmware-matrix.sh --dry-run includes ubuntu-26.04 clone"

    local dry_reboot_out=""
    local tmp_log_dir="${TMPDIR:-/tmp}/vmware-dry-logs-$$"
    rc=0
    dry_reboot_out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --config "${REPO_ROOT}/config/vmware-lab.conf.example" --profiles-manifest "${tmp_dry_manifest}" --log-dir "${tmp_log_dir}" --dry-run --verify-reboot --verify-live --colocated 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --verify-reboot --verify-live --colocated exits cleanly"
    assert_match "deprecated; mapping to --profile colocated-containers" "${dry_reboot_out}" "run-vmware-matrix.sh --colocated emits deprecation warning"
    assert_match "profile='colocated-containers'" "${dry_reboot_out}" "run-vmware-matrix.sh --colocated maps to --profile colocated-containers"
    assert_match "Reboot 'clone-ubuntu-24\.04'" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run includes post-reboot verification step"
    assert_match "verify-live-server\.sh" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run includes --verify-live external probe step"
    assert_match "Log output to '${tmp_log_dir}/ubuntu-24\.04-colocated-containers\.log'" "${dry_reboot_out}" "run-vmware-matrix.sh --dry-run previews per-profile log file path"
    if [[ -d "${tmp_log_dir}" ]]; then
        log_test_fail "run-vmware-matrix.sh --dry-run does not create log directory" "Found unexpected ${tmp_log_dir}"
        rm -rf "${tmp_log_dir}"
    else
        log_test_pass "run-vmware-matrix.sh --dry-run does not create log directory"
    fi
    rm -f "${tmp_dry_manifest}"

    local vmw_runner_txt=""
    vmw_runner_txt="$(cat "${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh")"
    assert_match 'run_logged_step' "${vmw_runner_txt}" "run-vmware-matrix.sh logs commands via run_logged_step"
    assert_match 'PIPESTATUS' "${vmw_runner_txt}" "run-vmware-matrix.sh preserves exit code via PIPESTATUS"
    assert_match 'extract_sanitized_log_reason' "${vmw_runner_txt}" "run-vmware-matrix.sh sanitizes error reason before recording state"
    assert_match 'chmod 700 "\$\{ACTIVE_LOG_DIR\}"' "${vmw_runner_txt}" "run-vmware-matrix.sh restricts log directory permissions to 0700"
    assert_match 'chmod 600 "\$\{profile_log\}"' "${vmw_runner_txt}" "run-vmware-matrix.sh restricts per-profile log permissions to 0600"
    assert_match 'remote_exit=' "$(cat "${REPO_ROOT}/deploy.sh")" "deploy.sh preserves remote setup exit code in fatal error message"

    # Regression: vm_resolve_reachable_ip must deduplicate identical host/NAT IPs (UFW LIMIT 6/30s)
    local dedup_count=""
    dedup_count="$(
        probe_calls=0
        # shellcheck disable=SC2329
        tcp_port_open() {
            probe_calls=$((probe_calls + 1))
            return 1
        }
        vm_resolve_reachable_ip "/bin/true" "dummy.vmx" "192.0.2.99" "192.0.2.99" "22" "auto" > /dev/null 2>&1 || true
        echo "${probe_calls}"
    )"
    assert_equals "1" "${dedup_count}" "vm_resolve_reachable_ip probes identical host/NAT IP only once"

    # Regression: vm_wait_ssh must emit ONLY IPv4 on stdout (logs go to stderr)
    vm_resolve_reachable_ip() {
        echo "192.0.2.55"
    }
    local resolved_stdout=""
    resolved_stdout="$(vm_wait_ssh "/bin/true" "clone-test-ubuntu24" "dummy.vmx" "192.0.2.55" "198.51.100.55" "22" "auto" "5" 2> /dev/null)"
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

test_pr1_enterprise_hardening_contracts() {
    echo "=== Running PR-1 Gatekeeper Trusted Worktree, CodeQL & Upstream Pins Contracts ==="

    local ci_yml="${REPO_ROOT}/.github/workflows/ci.yml"
    local codeql_yml="${REPO_ROOT}/.github/workflows/codeql.yml"

    # WP-01: ci.yml main-gatekeeper must run from detached origin/main trusted worktree
    local gk_block=""
    gk_block="$(sed -n '/^  main-gatekeeper:/,$p' "${ci_yml}")"
    assert_match 'git worktree add --detach "\$\{TRUSTED_WT\}" origin/main' "${gk_block}" \
        "ci.yml main-gatekeeper creates detached trusted worktree at origin/main"
    assert_match '"\$\{TRUSTED_WT\}/\.agents/scripts/gatekeeper-main\.sh"' "${gk_block}" \
        "ci.yml main-gatekeeper invokes gatekeeper-main.sh from trusted worktree"
    assert_match 'MATRIX_ATTESTOR_PUBKEY="\$\{TRUSTED_WT\}/\.github/matrix-attestor-pubkey\.asc"' "${gk_block}" \
        "ci.yml main-gatekeeper pins MATRIX_ATTESTOR_PUBKEY from trusted worktree"
    assert_match '--profiles-manifest "\$\{TRUSTED_WT\}/\.agents/knowledge/matrix-profiles\.json"' "${gk_block}" \
        "ci.yml main-gatekeeper pins profiles manifest from trusted worktree"

    # WP-01 negative test: PR modifying gatekeeper-main.sh to 'exit 0' cannot bypass origin/main worktree
    local sandbox_base=""
    sandbox_base="$(mktemp -d)"
    local origin_bare="${sandbox_base}/origin.git"
    local work_repo="${sandbox_base}/work"
    git init --bare -b main "${origin_bare}" > /dev/null 2>&1
    git init -b main "${work_repo}" > /dev/null 2>&1
    git -C "${work_repo}" config user.name "Test Runner"
    git -C "${work_repo}" config user.email "test@example.invalid"
    git -C "${work_repo}" config commit.gpgSign false
    git -C "${work_repo}" config tag.gpgSign false
    mkdir -p "${work_repo}/.agents/scripts" "${work_repo}/.agents/knowledge" "${work_repo}/.github"
    cat << 'SH' > "${work_repo}/.agents/scripts/gatekeeper-main.sh"
#!/bin/bash
exit 1
SH
    chmod +x "${work_repo}/.agents/scripts/gatekeeper-main.sh"
    printf 'DUMMY_KEY\n' > "${work_repo}/.github/matrix-attestor-pubkey.asc"
    printf '{}\n' > "${work_repo}/.agents/knowledge/matrix-profiles.json"
    printf '{}\n' > "${work_repo}/.agents/knowledge/os-matrix-state.json"
    printf 'SIG\n' > "${work_repo}/.agents/knowledge/os-matrix-state.json.asc"
    git -C "${work_repo}" add -A
    git -C "${work_repo}" commit -m "trusted main" > /dev/null 2>&1
    git -C "${work_repo}" remote add origin "${origin_bare}"
    git -C "${work_repo}" push -u origin main > /dev/null 2>&1
    git -C "${work_repo}" checkout -b pr-bypass > /dev/null 2>&1
    cat << 'SH' > "${work_repo}/.agents/scripts/gatekeeper-main.sh"
#!/bin/bash
exit 0
SH
    chmod +x "${work_repo}/.agents/scripts/gatekeeper-main.sh"
    git -C "${work_repo}" add .agents/scripts/gatekeeper-main.sh
    git -C "${work_repo}" commit -m "attempt gatekeeper bypass" > /dev/null 2>&1
    local pr_sha=""
    pr_sha="$(git -C "${work_repo}" rev-parse HEAD)"
    local trusted_wt="${sandbox_base}/trusted-wt"
    git -C "${work_repo}" fetch --no-tags origin main > /dev/null 2>&1
    git -C "${work_repo}" worktree add --detach "${trusted_wt}" origin/main > /dev/null 2>&1
    local bypass_rc=0
    MATRIX_STATE_FILE="${work_repo}/.agents/knowledge/os-matrix-state.json" \
        MATRIX_ATTESTATION_SIG="${work_repo}/.agents/knowledge/os-matrix-state.json.asc" \
        MATRIX_ATTESTOR_PUBKEY="${trusted_wt}/.github/matrix-attestor-pubkey.asc" \
        "${trusted_wt}/.agents/scripts/gatekeeper-main.sh" \
        --branch main \
        --commit "${pr_sha}" \
        --repo-root "${work_repo}" \
        --profiles-manifest "${trusted_wt}/.agents/knowledge/matrix-profiles.json" > /dev/null 2>&1 || bypass_rc=$?
    git -C "${work_repo}" worktree remove --force "${trusted_wt}" > /dev/null 2>&1 || true
    assert_equals "1" "${bypass_rc}" "PR modifying gatekeeper-main.sh to exit 0 cannot bypass trusted origin/main worktree"
    rm -rf "${sandbox_base}"

    # WP-07: codeql.yml includes github.event_name in concurrency group & ci.yml validates JSON manifests
    assert_match 'group: codeql-\$\{\{ github\.workflow \}\}-\$\{\{ github\.event_name \}\}-\$\{\{ github\.ref \}\}' \
        "$(cat "${codeql_yml}")" "codeql.yml concurrency.group includes github.event_name"
    assert_match 'jq empty "\$\{f\}"' "$(cat "${ci_yml}")" \
        "ci.yml validates governance JSON manifests with jq empty"

    # WP-03 negative test 1: cross-file image digest DRIFT must fail non-zero even with --mock-releases
    local drift_repo=""
    drift_repo="$(mktemp -d)"
    mkdir -p "${drift_repo}/.github/workflows" "${drift_repo}/.agents/scripts"
    local sha_a="1111111111111111111111111111111111111111111111111111111111111111"
    local sha_b="2222222222222222222222222222222222222222222222222222222222222222"
    printf 'image: "ubuntu:24.04@sha256:%s"\n' "${sha_a}" > "${drift_repo}/.github/workflows/a.yml"
    printf 'image="ubuntu:24.04@sha256:%s"\n' "${sha_b}" > "${drift_repo}/.agents/scripts/b.sh"
    local mock_json="${drift_repo}/mock.json"
    python3 - "${mock_json}" << 'PYEOF'
import json
import sys
json.dump({
    "releases": {
        "rhysd/actionlint": {"tag_name": "v1.7.12", "body": ""},
        "astral-sh/ruff": {"tag_name": "0.17.8", "body": ""},
        "zizmorcore/zizmor": {"tag_name": "v1.34.0", "body": ""},
        "DNSCrypt/dnscrypt-proxy": {"tag_name": "2.1.22", "body": ""},
    },
    "advisories": {},
}, open(sys.argv[1], "w", encoding="utf-8"))
PYEOF
    cp -a "${REPO_ROOT}/.agents/scripts/check-upstream-pins.sh" "${drift_repo}/.agents/scripts/check-upstream-pins.sh"
    mkdir -p "${drift_repo}/.agents/scripts/lib"
    cp -a "${REPO_ROOT}/.agents/scripts/lib/common.sh" "${drift_repo}/.agents/scripts/lib/common.sh"
    cp -a "${REPO_ROOT}/lib" "${drift_repo}/lib"
    git -C "${drift_repo}" init -b develop > /dev/null 2>&1
    local drift_out=""
    local drift_rc=0
    drift_out="$("${drift_repo}/.agents/scripts/check-upstream-pins.sh" \
        --ci-file "${REPO_ROOT}/.github/workflows/ci.yml" \
        --constants "${REPO_ROOT}/lib/constants.sh" \
        --mock-releases "${mock_json}" \
        --skip-images \
        --format text 2>&1)" || drift_rc=$?
    assert_equals "1" "${drift_rc}" "check-upstream-pins.sh fails non-zero on cross-file container digest drift"
    assert_match "DRIFT" "${drift_out}" "check-upstream-pins.sh reports DRIFT status"
    assert_match "\.github/workflows/a\.yml" "${drift_out}" "check-upstream-pins.sh reports first drifting file"
    assert_match "\.agents/scripts/b\.sh" "${drift_out}" "check-upstream-pins.sh reports second drifting file"
    rm -rf "${drift_repo}"

    # WP-03 negative test 2: unsupported registry inspection failure fails closed under --strict
    local reg_repo=""
    reg_repo="$(mktemp -d)"
    mkdir -p "${reg_repo}/.github/workflows" "${reg_repo}/.agents/scripts/lib"
    printf 'image: "example.invalid/org/tool:1.0@sha256:%s"\n' "${sha_a}" > "${reg_repo}/.github/workflows/img.yml"
    cp -a "${REPO_ROOT}/.agents/scripts/check-upstream-pins.sh" "${reg_repo}/.agents/scripts/check-upstream-pins.sh"
    cp -a "${REPO_ROOT}/.agents/scripts/lib/common.sh" "${reg_repo}/.agents/scripts/lib/common.sh"
    cp -a "${REPO_ROOT}/lib" "${reg_repo}/lib"
    git -C "${reg_repo}" init -b develop > /dev/null 2>&1
    local reg_out=""
    local reg_rc=0
    reg_out="$(PATH="/usr/bin:/bin" "${reg_repo}/.agents/scripts/check-upstream-pins.sh" \
        --ci-file "${REPO_ROOT}/.github/workflows/ci.yml" \
        --constants "${REPO_ROOT}/lib/constants.sh" \
        --strict \
        --format text 2>&1)" || reg_rc=$?
    assert_equals "1" "${reg_rc}" "check-upstream-pins.sh fails closed on unsupported/unreachable registry under --strict"
    assert_match "Registry digest check failed" "${reg_out}" "check-upstream-pins.sh logs registry inspection failure in errors"
    rm -rf "${reg_repo}"
}

test_code_tree_parity_with_origin_main() {
    echo "=== Running code_tree_hash Parity & Post-Reboot Cooldown Contract Tests ==="
    local sandbox=""
    sandbox="$(mktemp -d)"
    local fake_repo="${sandbox}/repo"
    mkdir -p "${fake_repo}/.github/actions/build-and-scan-sbom" "${fake_repo}/lib" "${fake_repo}/config" "${fake_repo}/.agents/knowledge"
    printf 'name: test\n' > "${fake_repo}/.github/actions/build-and-scan-sbom/action.yml"
    printf '#!/bin/bash\n' > "${fake_repo}/deploy.sh"
    cp "${REPO_ROOT}/config/server.conf.example" "${fake_repo}/config/server.conf.example"
    cp "${REPO_ROOT}/.agents/knowledge/matrix-profiles.json" "${fake_repo}/.agents/knowledge/matrix-profiles.json"
    git init -b develop "${fake_repo}" > /dev/null 2>&1
    git -C "${fake_repo}" config user.name "Test"
    git -C "${fake_repo}" config user.email "test@example.invalid"
    git -C "${fake_repo}" config commit.gpgSign false
    git -C "${fake_repo}" add -A
    git -C "${fake_repo}" commit -m "base" > /dev/null 2>&1

    # shellcheck source=.agents/scripts/lib/os_matrix_def.sh
    source "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh"
    local c1="" c2="" h1="" h2=""
    c1="$(git -C "${fake_repo}" rev-parse HEAD)"
    h1="$(compute_code_tree_hash "${fake_repo}" "${c1}")"

    printf 'name: test-modified\n' > "${fake_repo}/.github/actions/build-and-scan-sbom/action.yml"
    git -C "${fake_repo}" add .github/actions/build-and-scan-sbom/action.yml
    git -C "${fake_repo}" commit -m "modify composite action" > /dev/null 2>&1
    c2="$(git -C "${fake_repo}" rev-parse HEAD)"
    h2="$(compute_code_tree_hash "${fake_repo}" "${c2}")"

    assert_equals "${h1}" "${h2}" "Modifying .github/actions does not alter code_tree_hash (origin/main v2.6.0 parity)"

    # Verify single source of truth array excludes .github/actions and keeps canonical dirs/files
    local found_actions="false"
    local d=""
    for d in "${MATRIX_CODE_TREE_DIRS[@]}"; do
        if [[ "${d}" == ".github/actions" ]]; then
            found_actions="true"
            break
        fi
    done
    assert_equals "false" "${found_actions}" "MATRIX_CODE_TREE_DIRS excludes .github/actions for origin/main parity"

    local expected_files="deploy.sh setup.sh config/server.conf.example Makefile .agents/knowledge/matrix-profiles.json"
    local expected_dirs="lib templates .github/workflows .agents/scripts .agents/hooks tests"
    assert_equals "${expected_files}" "${MATRIX_CODE_TREE_FILES[*]}" "MATRIX_CODE_TREE_FILES matches canonical origin/main file list"
    assert_equals "${expected_dirs}" "${MATRIX_CODE_TREE_DIRS[*]}" "MATRIX_CODE_TREE_DIRS matches canonical origin/main dir list"

    # Verify run-vmware-matrix.sh waits SSH_RATE_LIMIT_COOLDOWN_SEC between post-reboot render_verify_conf and --verify
    local post_reboot_block=""
    post_reboot_block="$(awk '/if \[\[ "\$\{status\}" -eq 0 && "\$\{VERIFY_REBOOT\}" == true \]\]; then/,/if \[\[ "\$\{status\}" -eq 0 && "\$\{VERIFY_LIVE\}" == true \]\]; then/' "${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh")"
    assert_match 'render_verify_conf "\$\{reboot_ip\}"' "${post_reboot_block}" "post-reboot block renders verify conf for reboot_ip"
    assert_match 'sleep "\$\{SSH_RATE_LIMIT_COOLDOWN_SEC\}"' "${post_reboot_block}" "post-reboot block waits SSH_RATE_LIMIT_COOLDOWN_SEC before --verify"
    assert_match 'deploy\.sh" --config "\$\{tmp_conf\}" --verify' "${post_reboot_block}" "post-reboot block runs deploy.sh --verify"

    local line_render="" line_sleep="" line_verify=""
    # shellcheck disable=SC2016
    line_render="$(grep -n 'render_verify_conf "${reboot_ip}"' <<< "${post_reboot_block}" | head -n 1 | cut -d: -f1)"
    # shellcheck disable=SC2016
    line_sleep="$(grep -n 'sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"' <<< "${post_reboot_block}" | head -n 1 | cut -d: -f1)"
    # shellcheck disable=SC2016
    line_verify="$(grep -n 'deploy\.sh" --config "${tmp_conf}" --verify' <<< "${post_reboot_block}" | head -n 1 | cut -d: -f1)"
    if [[ -n "${line_render}" && -n "${line_sleep}" && -n "${line_verify}" && "${line_render}" -lt "${line_sleep}" && "${line_sleep}" -lt "${line_verify}" ]]; then
        log_test_pass "post-reboot cooldown sleep is ordered between render_verify_conf and deploy.sh --verify"
    else
        log_test_fail "post-reboot cooldown sleep is ordered between render_verify_conf and deploy.sh --verify" \
            "render=${line_render}, sleep=${line_sleep}, verify=${line_verify}"
    fi

    # Verify workflow_pr.sh stages both os-matrix-state.json and os-matrix-state.json.asc
    local wf_pr_txt=""
    wf_pr_txt="$(cat "${REPO_ROOT}/.agents/scripts/lib/workflow_pr.sh")"
    assert_match 'os-matrix-state\.json\.asc' "${wf_pr_txt}" "workflow_pr.sh handles os-matrix-state.json.asc"
    assert_match 'verify_matrix_state_signature' "${wf_pr_txt}" "workflow_pr.sh verifies detached matrix signature before branching"
    assert_match 'EXIT_CODE_GATE_BLOCKED' "${wf_pr_txt}" "workflow_pr.sh exits EXIT_CODE_GATE_BLOCKED when .asc signature is missing/stale"

    rm -rf "${sandbox}"
}

main() {
    test_ubuntu_lts_matrix_definition
    test_dual_tier_gatekeeper_hash
    test_vmware_safety_guards
    test_generic_cd_orchestrator
    test_pr1_enterprise_hardening_contracts
    test_code_tree_parity_with_origin_main

    echo ""
    echo "Workflow & Matrix Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
