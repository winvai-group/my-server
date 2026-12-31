#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_workflow_and_vmware_units.sh
# Purpose: Direct unit tests for .agents/scripts/lib/{workflow_pr,vmware_ctl,
#          live_probes}.sh using isolated temp sandboxes and fake CLI binaries.
#          Intentionally avoids 'env -i' so kcov traces every executed line.
# ==============================================================================
# shellcheck disable=SC2030,SC2031

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh"
# shellcheck source=.agents/scripts/lib/workflow_pr.sh
source "${REPO_ROOT}/.agents/scripts/lib/workflow_pr.sh"
# shellcheck source=.agents/scripts/lib/vmware_ctl.sh
source "${REPO_ROOT}/.agents/scripts/lib/vmware_ctl.sh"
# shellcheck source=.agents/scripts/lib/live_probes.sh
source "${REPO_ROOT}/.agents/scripts/lib/live_probes.sh"

# Baseline constants needed by live_probes.sh helpers (no lib/common.sh COLOR_* conflict)
readonly LOOPBACK_IPV4="127.0.0.1"
readonly CONNECT_TIMEOUT_SEC=3
readonly SSH_COMMAND_TIMEOUT_SEC=3
readonly SSH_BANNER_PROBE_TIMEOUT_SEC=1
readonly MAX_SERVICE_WAIT_ATTEMPTS=2
readonly EPHEMERAL_PORT_MIN=32768

test_workflow_pr_helpers() {
    echo "=== Testing workflow_pr.sh Helpers ==="

    local sandbox
    sandbox="$(create_test_sandbox)"

    # extract_release_notes_from_changelog
    local cl="${sandbox}/CHANGELOG.md"
    local repo_ver=""
    repo_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    cat << EOF > "${cl}"
# Changelog

## [${repo_ver}] - 2026-12-29

### Added
- Test feature line.

## [0.1.0] - 2026-01-01
- Old line.
EOF
    local notes=""
    notes="$(extract_release_notes_from_changelog "${cl}" "${repo_ver}")"
    assert_match 'Test feature line\.' "${notes}" "extract_release_notes_from_changelog extracts matching version section"
    if grep -q 'Old line\.' <<< "${notes}"; then
        log_test_fail "extract_release_notes_from_changelog stops at next heading" "Leaked old line"
    else
        log_test_pass "extract_release_notes_from_changelog stops at next heading"
    fi

    # Prerelease heading guard: 2.6.0 must not match 2.6.0-rc.1 when rc appears earlier
    local cl_pre="${sandbox}/CHANGELOG-pre.md"
    cat << 'EOF' > "${cl_pre}"
# Changelog

## [2.6.0-rc.1] - 2026-12-29
- rc entry

## [2.6.0] - 2026-12-30
- ga entry
EOF
    local pre_notes=""
    pre_notes="$(extract_release_notes_from_changelog "${cl_pre}" "2.6.0")"
    assert_match "ga entry" "${pre_notes}" "extract_release_notes_from_changelog matches exact GA heading"
    if grep -q "rc entry" <<< "${pre_notes}"; then
        log_test_fail "extract_release_notes_from_changelog skips prerelease prefix" "Matched 2.6.0-rc.1"
    else
        log_test_pass "extract_release_notes_from_changelog skips prerelease prefix"
    fi

    # PR body builders
    local b1="" b2="" b3=""
    b1="$(build_develop_pr_body "feat/demo")"
    assert_match 'feat/demo' "${b1}" "build_develop_pr_body embeds source branch"

    local fake_repo="${sandbox}/repo"
    git init -b develop "${fake_repo}" > /dev/null 2>&1
    git -C "${fake_repo}" config user.name "Test"
    git -C "${fake_repo}" config user.email "test@example.invalid"
    git -C "${fake_repo}" config commit.gpgSign false
    mkdir -p "${fake_repo}/.agents/knowledge" "${fake_repo}/.agents/scripts/lib" "${fake_repo}/config" "${fake_repo}/lib"
    cp "${REPO_ROOT}/config/server.conf.example" "${fake_repo}/config/server.conf.example"
    cp "${REPO_ROOT}/.agents/knowledge/matrix-profiles.json" "${fake_repo}/.agents/knowledge/matrix-profiles.json"
    cp "${REPO_ROOT}/.agents/scripts/lib/common.sh" "${fake_repo}/.agents/scripts/lib/common.sh"
    cp "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh" "${fake_repo}/.agents/scripts/lib/os_matrix_def.sh"
    cp "${REPO_ROOT}/lib/constants.sh" "${fake_repo}/lib/constants.sh"
    cp "${cl}" "${fake_repo}/CHANGELOG.md"
    git -C "${fake_repo}" add -A
    git -C "${fake_repo}" commit -m "init" > /dev/null 2>&1
    local sha=""
    sha="$(git -C "${fake_repo}" rev-parse HEAD)"
    local thash=""
    thash="$(compute_code_tree_hash "${fake_repo}")"
    local st="${fake_repo}/.agents/knowledge/os-matrix-state.json"

    b2="$(build_release_prep_pr_body "${fake_repo}" "${REPO_ROOT}/.agents/scripts" "${repo_ver}" "chore/release-test")"
    assert_match "${repo_ver}" "${b2}" "build_release_prep_pr_body embeds version"
    b3="$(build_release_pr_body "${fake_repo}" "${REPO_ROOT}/.agents/scripts" "${repo_ver}")"
    assert_match 'Merge Commit' "${b3}" "build_release_pr_body reminds operator to use Merge Commit"

    # has_valid_vmware_pass negative (missing state) & positive
    local rc=0
    has_valid_vmware_pass "${sandbox}/no-state-repo" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "has_valid_vmware_pass returns 1 when state file is missing"

    python3 - "${st}" "${sha}" "${thash}" << 'PYEOF'
import json
import sys
out, sha, th = sys.argv[1:4]
profs = ["standalone-web", "supabase-stack", "vpn-gateway", "vpn-nftables"]
targets = {}
for osn in ("ubuntu-24.04", "ubuntu-26.04"):
    p = {
        pid: {
            "tested": True, "status": "PASS", "commit_sha": sha, "code_tree_hash": th,
            "attested_by": "vmware-runner", "verify_reboot": True, "verify_live": True,
        } for pid in profs
    }
    targets[osn] = {"real_host_e2e": {"tested": True, "status": "PASS", "profiles": p}}
json.dump({"schema_version": 2, "commit_sha": sha, "code_tree_hash": th, "targets": targets}, open(out, "w", encoding="utf-8"))
PYEOF
    rc=0
    has_valid_vmware_pass "${fake_repo}" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "has_valid_vmware_pass returns 0 for complete 8/8 reboot+live PASS state"

    # assert_release_branch_absent passes when branch absent
    rc=0
    assert_release_branch_absent "${fake_repo}" "chore/release-missing" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "assert_release_branch_absent returns 0 when branch is absent"

    # execute_release_pr_flow --dry-run (both reuse=false and reuse=true)
    local out=""
    out="$(execute_release_pr_flow "${fake_repo}" "${REPO_ROOT}/.agents/scripts" "true" "minor" "--reclone" "false" "true" 2>&1)"
    assert_match 'run-vmware-matrix\.sh' "${out}" "execute_release_pr_flow dry-run prints VMware matrix step"
    out="$(execute_release_pr_flow "${fake_repo}" "${REPO_ROOT}/.agents/scripts" "true" "minor" "--reclone" "true" "true" 2>&1)"
    assert_match 'reuse|Check if 8/8' "${out}" "execute_release_pr_flow dry-run honors reuse_valid_matrix=true"

    # execute_promote_main_flow --dry-run
    out="$(execute_promote_main_flow "${fake_repo}" "${REPO_ROOT}/.agents/scripts" "true" 2>&1)"
    assert_match 'gh pr create --base main --head develop' "${out}" "execute_promote_main_flow dry-run previews promotion"

    # execute_pr_develop_flow --dry-run
    git -C "${fake_repo}" checkout -b feat/demo-pr > /dev/null 2>&1
    out="$(execute_pr_develop_flow "${fake_repo}" "true" "false" "true" 2>&1)"
    assert_match 'gh pr' "${out}" "execute_pr_develop_flow dry-run previews PR creation"

    # Live update_github_pr (REST PATCH + gh pr edit fallback via fake gh on PATH)
    local fake_bin="${sandbox}/fake-bin"
    mkdir -p "${fake_bin}"
    local gh_log="${sandbox}/gh.log"
    cat << EOF > "${fake_bin}/gh"
#!/bin/bash
printf '%s\n' "\$*" >> "${gh_log}"
case "\$1 \$2" in
    "api -X")
        exit "\${FAKE_API_RC:-0}"
        ;;
    "pr list")
        if [[ -n "\${FAKE_EXISTING_PR:-}" ]]; then
            printf '%s\n' "\${FAKE_EXISTING_PR}"
        fi
        ;;
    "pr create")
        printf 'https://github.com/example-org/example-repo/pull/99\n'
        ;;
    "pr edit"|"pr merge")
        exit 0
        ;;
esac
EOF
    chmod +x "${fake_bin}/gh"
    local old_path="${PATH}"
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        FAKE_API_RC=0 update_github_pr "https://github.com/example-org/example-repo/pull/99" "Body" "Title" > /dev/null 2>&1
        FAKE_API_RC=1 update_github_pr "https://github.com/example-org/example-repo/pull/99" "Body 2" "Title 2" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "update_github_pr handles REST PATCH and gh pr edit fallback via fake gh"
    assert_match 'repos/example-org/example-repo/pulls/99' "$(cat "${gh_log}")" "update_github_pr calls REST PATCH endpoint"
    assert_match 'pr edit https://github\.com/example-org/example-repo/pull/99' "$(cat "${gh_log}")" "update_github_pr falls back to gh pr edit"

    # Live execute_promote_main_flow with bare origin + clean develop + valid VERSION/CHANGELOG + fake gatekeeper + fake gh
    local bare_origin="${sandbox}/origin.git"
    git init --bare -b main "${bare_origin}" > /dev/null 2>&1
    git -C "${fake_repo}" checkout -B develop > /dev/null 2>&1
    printf '%s\n' "${repo_ver}" > "${fake_repo}/VERSION"
    git -C "${fake_repo}" add -A
    git -C "${fake_repo}" commit -m "chore: set VERSION and matrix state" > /dev/null 2>&1
    git -C "${fake_repo}" remote add origin "${bare_origin}"
    git -C "${fake_repo}" push -u origin develop > /dev/null 2>&1
    local fake_scripts="${sandbox}/fake-scripts"
    mkdir -p "${fake_scripts}"
    cat << 'SH' > "${fake_scripts}/gatekeeper-main.sh"
#!/bin/bash
exit 0
SH
    chmod +x "${fake_scripts}/gatekeeper-main.sh"
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_promote_main_flow "${fake_repo}" "${fake_scripts}" "false" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "execute_promote_main_flow succeeds on clean develop with green gatekeeper"

    # Negative: execute_promote_main_flow fails closed when gatekeeper fails
    cat << 'SH' > "${fake_scripts}/gatekeeper-main.sh"
#!/bin/bash
exit 1
SH
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_promote_main_flow "${fake_repo}" "${fake_scripts}" "false" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_promote_main_flow fails closed when gatekeeper fails"

    # Negative: execute_pr_develop_flow blocks on develop branch
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_pr_develop_flow "${fake_repo}" "false" "false" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_pr_develop_flow refuses running directly from develop"

    # Live execute_pr_develop_flow on feature branch with fake gh
    git -C "${fake_repo}" checkout -b feat/live-flow > /dev/null 2>&1
    printf 'change\n' > "${fake_repo}/c.txt"
    git -C "${fake_repo}" add c.txt
    git -C "${fake_repo}" commit -m "feat: live test" > /dev/null 2>&1
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        # shellcheck disable=SC2317,SC2329 # Invoked dynamically as check_fn callback
        check_ok() { return 0; }
        execute_pr_develop_flow "${fake_repo}" "false" "false" "check_ok" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "execute_pr_develop_flow pushes and opens PR on feature branch"

    # Live execute_pr_develop_flow updating existing PR with --auto-squash
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        # shellcheck disable=SC2317,SC2329 # Invoked dynamically as check_fn callback
        check_ok() { return 0; }
        FAKE_EXISTING_PR="https://github.com/example-org/example-repo/pull/77" \
            execute_pr_develop_flow "${fake_repo}" "false" "true" "check_ok" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "execute_pr_develop_flow updates existing PR and enables auto-squash"

    # Live execute_promote_main_flow updating existing PR + negative branches
    git -C "${fake_repo}" checkout develop > /dev/null 2>&1
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        cat << 'SH' > "${fake_scripts}/gatekeeper-main.sh"
#!/bin/bash
exit 0
SH
        FAKE_EXISTING_PR="https://github.com/example-org/example-repo/pull/88" \
            execute_promote_main_flow "${fake_repo}" "${fake_scripts}" "false" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "execute_promote_main_flow updates existing PR develop -> main"

    # Negative: execute_release_pr_flow rejects non-develop branch and dirty tree
    git -C "${fake_repo}" checkout feat/live-flow > /dev/null 2>&1
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow refuses non-develop branch"

    git -C "${fake_repo}" checkout develop > /dev/null 2>&1
    printf 'dirty\n' > "${fake_repo}/dirty.tmp"
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow refuses dirty working tree"
    rm -f "${fake_repo}/dirty.tmp"

    # Negative & positive dirty-tree guard tests for --reuse-valid-matrix (WP-3)
    local dirty_out=""
    # Modify ONLY os-matrix-state.json and add untracked os-matrix-state.json.asc
    printf '\n' >> "${fake_repo}/.agents/knowledge/os-matrix-state.json"
    printf 'DUMMY_SIG\n' > "${fake_repo}/.agents/knowledge/os-matrix-state.json.asc"

    # With reuse_valid_matrix=false, dirty os-matrix-state.json must fail closed
    rc=0
    dirty_out="$(
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "false" "true" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow refuses dirty os-matrix-state.json when reuse_valid_matrix=false"
    assert_match "Working tree on 'develop' is dirty" "${dirty_out}" "dirty guard reports dirty tree when reuse_valid_matrix=false"

    # With reuse_valid_matrix=true and ONLY matrix state + .asc dirty, guard must PASS (fails later on invalid semver)
    cat << 'SH' > "${fake_scripts}/release-version.sh"
#!/bin/bash
if [[ "$1" == "--print-next" ]]; then
    echo "not-semver"
fi
exit 0
SH
    chmod +x "${fake_scripts}/release-version.sh"
    rc=0
    dirty_out="$(
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow advances past dirty guard when only matrix files are dirty"
    assert_match "Computed invalid next SemVer" "${dirty_out}" "dirty guard allowed matrix-only changes with reuse_valid_matrix=true"

    # With reuse_valid_matrix=true and an unrelated dirty/untracked file (including spaces), must fail closed
    printf 'extra\n' > "${fake_repo}/extra file.txt"
    rc=0
    dirty_out="$(
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow refuses unrelated dirty file even with reuse_valid_matrix=true"
    assert_match "Working tree on 'develop' is dirty \('extra file\.txt'\)" "${dirty_out}" "dirty guard catches unrelated file with spaces"
    rm -f "${fake_repo}/extra file.txt"

    # With reuse_valid_matrix=true and a staged rename, must fail closed
    printf 'rename-src\n' > "${fake_repo}/README.md"
    git -C "${fake_repo}" add README.md
    git -C "${fake_repo}" commit -m "docs: add rename source" > /dev/null 2>&1
    git -C "${fake_repo}" mv README.md .agents/knowledge/os-matrix-state.json.renamed
    rc=0
    dirty_out="$(
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow refuses staged rename even with reuse_valid_matrix=true"
    assert_match "rename/copy" "${dirty_out}" "dirty guard catches staged rename/copy"
    git -C "${fake_repo}" reset --hard HEAD~1 > /dev/null 2>&1
    git -C "${fake_repo}" checkout -- .agents/knowledge/os-matrix-state.json
    rm -f "${fake_repo}/.agents/knowledge/os-matrix-state.json.asc"

    # Negative: execute_release_pr_flow rejects invalid computed SemVer & branch collision
    cat << 'SH' > "${fake_scripts}/release-version.sh"
#!/bin/bash
if [[ "$1" == "--print-next" ]]; then
    echo "not-semver"
fi
exit 0
SH
    chmod +x "${fake_scripts}/release-version.sh"
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow rejects invalid computed SemVer"

    cat << 'SH' > "${fake_scripts}/release-version.sh"
#!/bin/bash
if [[ "$1" == "--print-next" ]]; then
    echo "0.9.0"
elif [[ "$1" == "--bump" ]]; then
    exit 0
fi
exit 0
SH
    git -C "${fake_repo}" branch chore/release-v0.9.0 > /dev/null 2>&1
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "patch" "--reclone" "true" "true" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "1" "${rc}" "execute_release_pr_flow fails closed on existing chore/release-v* branch"
    git -C "${fake_repo}" branch -D chore/release-v0.9.0 > /dev/null 2>&1

    # Happy path: execute_release_pr_flow with reuse_valid_matrix=true and fake scripts
    cat << 'SH' > "${fake_scripts}/run-docker-matrix.sh"
#!/bin/bash
exit 0
SH
    cat << 'SH' > "${fake_scripts}/run-vmware-matrix.sh"
#!/bin/bash
exit 0
SH
    cat << 'SH' > "${fake_scripts}/gatekeeper-main.sh"
#!/bin/bash
exit 0
SH
    chmod +x "${fake_scripts}/run-docker-matrix.sh" "${fake_scripts}/run-vmware-matrix.sh" "${fake_scripts}/gatekeeper-main.sh"
    mkdir -p "${fake_scripts}/lib"
    cp "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh" "${fake_scripts}/lib/os_matrix_def.sh"
    printf '\n## [0.9.0] - 2026-12-29\n- Neutral release prep test.\n' >> "${fake_repo}/CHANGELOG.md"
    git -C "${fake_repo}" add CHANGELOG.md
    git -C "${fake_repo}" commit -m "docs: add 0.9.0 test changelog entry" > /dev/null 2>&1
    git -C "${fake_repo}" push origin develop > /dev/null 2>&1
    # Negative test: missing/invalid detached signature exits 2 (EXIT_CODE_GATE_BLOCKED) and stays on develop
    rc=0
    local neg_out=""
    neg_out="$(
        export PATH="${fake_bin}:${old_path}"
        # shellcheck disable=SC2317,SC2329 # Invoked dynamically as check_fn callback
        check_ok() { return 0; }
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "minor" "--reclone" "true" "check_ok" 2>&1
    )" || rc=$?
    assert_equals "2" "${rc}" "execute_release_pr_flow exits 2 when os-matrix-state.json.asc is missing"
    assert_match "sign-matrix-state\.sh" "${neg_out}" "execute_release_pr_flow prints sign-matrix-state.sh instruction on missing .asc"
    assert_equals "develop" "$(git -C "${fake_repo}" rev-parse --abbrev-ref HEAD)" "execute_release_pr_flow stays on develop when .asc missing"

    # Happy path: execute_release_pr_flow with mocked signature check (hermetic: CI uses fetch-depth: 1 without origin/main)
    rc=0
    (
        export PATH="${fake_bin}:${old_path}"
        # shellcheck disable=SC2317,SC2329 # Invoked dynamically as check_fn callback
        check_ok() { return 0; }
        # shellcheck disable=SC2317,SC2329 # Hermetic stub isolating PR branch/commit flow from host GPG & origin/main
        verify_matrix_state_signature() { return 0; }
        execute_release_pr_flow "${fake_repo}" "${fake_scripts}" "false" "minor" "--reclone" "true" "check_ok" > /dev/null 2>&1
    ) || rc=$?
    assert_equals "0" "${rc}" "execute_release_pr_flow creates chore/release-v0.9.0 and opens PR via fake gh"
    assert_equals "chore/release-v0.9.0" "$(git -C "${fake_repo}" rev-parse --abbrev-ref HEAD)" "execute_release_pr_flow checks out release branch"

    # Missing snapshot failure in vm_prepare_clean_clone handled in test_vmware_ctl_with_fake_vmrun
    cleanup_test_sandbox "${sandbox}"
}

test_vmware_ctl_with_fake_vmrun() {
    echo "=== Testing vmware_ctl.sh with Isolated Fake vmrun Binary ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    local fake_vmrun="${sandbox}/vmrun"
    local log_file="${sandbox}/vmrun.log"
    cat << EOF > "${fake_vmrun}"
#!/bin/bash
printf '%s\n' "\$*" >> "${log_file}"
case "\$1" in
    list)
        printf 'Total running VMs: %s\n' "\${FAKE_RUNNING_COUNT:-0}"
        if [[ "\${FAKE_RUNNING_COUNT:-0}" -gt 0 ]]; then
            printf 'C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx\n'
        fi
        ;;
    listSnapshots)
        printf 'Total snapshots: 1\nclean-baseline\n'
        ;;
    getGuestIPAddress)
        printf '192.0.2.77\n'
        ;;
    start|stop|deleteVM|clone|revertToSnapshot)
        exit 0
        ;;
esac
EOF
    chmod +x "${fake_vmrun}"

    local cnt=""
    cnt="$(FAKE_RUNNING_COUNT=0 get_running_vm_count "${fake_vmrun}")"
    assert_equals "0" "${cnt}" "get_running_vm_count returns 0 from fake vmrun"
    cnt="$(FAKE_RUNNING_COUNT=1 get_running_vm_count "${fake_vmrun}")"
    assert_equals "1" "${cnt}" "get_running_vm_count returns 1 from fake vmrun"

    local rc=0
    (FAKE_RUNNING_COUNT=0 assert_zero_running_vms "${fake_vmrun}") > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "assert_zero_running_vms passes when 0 VMs running"
    rc=0
    (FAKE_RUNNING_COUNT=1 assert_zero_running_vms "${fake_vmrun}") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "assert_zero_running_vms fails closed when VMs are running"

    rc=0
    FAKE_RUNNING_COUNT=1 vm_is_running "${fake_vmrun}" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" || rc=$?
    assert_equals "0" "${rc}" "vm_is_running detects active clone VM"
    rc=0
    FAKE_RUNNING_COUNT=0 vm_is_running "${fake_vmrun}" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" || rc=$?
    assert_equals "1" "${rc}" "vm_is_running returns 1 when VM is stopped"

    rc=0
    vm_has_snapshot "${fake_vmrun}" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "clean-baseline" || rc=$?
    assert_equals "0" "${rc}" "vm_has_snapshot detects existing clean-baseline snapshot"
    rc=0
    vm_has_snapshot "${fake_vmrun}" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "missing-snap" || rc=$?
    assert_equals "1" "${rc}" "vm_has_snapshot returns 1 for missing snapshot"

    rc=0
    FAKE_RUNNING_COUNT=0 vm_stop_clean "${fake_vmrun}" "clone-test-u2404ser64b" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "vm_stop_clean returns 0 when clone already stopped"

    rc=0
    FAKE_RUNNING_COUNT=0 vm_start_nogui "${fake_vmrun}" "clone-test-u2404ser64b" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "vm_start_nogui succeeds via fake vmrun"

    # Reject golden template inside vm_prepare_clean_clone
    rc=0
    (vm_prepare_clean_clone "${fake_vmrun}" "test-u2404ser64b" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "test-u2404ser64b" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "reclone" "clean-baseline") > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "vm_prepare_clean_clone refuses golden template clone name"

    # Clone preparation on valid clone-* VM (reclone & snapshot modes)
    rc=0
    FAKE_RUNNING_COUNT=0 vm_prepare_clean_clone "${fake_vmrun}" "test-u2404ser64b" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "clone-test-u2404ser64b" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" "reclone" "clean-baseline" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "vm_prepare_clean_clone succeeds on valid clone-* target (reclone)"
    rc=0
    FAKE_RUNNING_COUNT=0 vm_prepare_clean_clone "${fake_vmrun}" "test-u2404ser64b" "C:\\VMs\\test-u2404ser64b\\test-u2404ser64b.vmx" "clone-test-u2404ser64b" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" "snapshot" "clean-baseline" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "vm_prepare_clean_clone succeeds on valid clone-* target (snapshot)"

    # vm_stop_clean when VM is active (graceful stop path)
    rc=0
    FAKE_RUNNING_COUNT=1 vm_stop_clean "${fake_vmrun}" "clone-test-u2404ser64b" "C:\\VMs\\clone-test-u2404ser64b\\clone-test-u2404ser64b.vmx" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "vm_stop_clean invokes vmrun stop on running clone"

    # vm_resolve_reachable_ip: host IP matches, nat IP matches, fallback guest IP fails closed
    local rip=""
    tcp_port_open() { [[ "$1" == "192.0.2.11" ]]; }
    rip="$(vm_resolve_reachable_ip "${fake_vmrun}" "dummy.vmx" "192.0.2.11" "198.51.100.11" "22" "host")"
    assert_equals "192.0.2.11" "${rip}" "vm_resolve_reachable_ip returns reachable host IP"
    tcp_port_open() { [[ "$1" == "198.51.100.12" ]]; }
    rip="$(vm_resolve_reachable_ip "${fake_vmrun}" "dummy.vmx" "192.0.2.12" "198.51.100.12" "22" "nat")"
    assert_equals "198.51.100.12" "${rip}" "vm_resolve_reachable_ip returns reachable NAT IP"
    tcp_port_open() { [[ "$1" == "192.0.2.77" ]]; }
    rip="$(vm_resolve_reachable_ip "${fake_vmrun}" "dummy.vmx" "" "" "22" "auto")"
    assert_equals "192.0.2.77" "${rip}" "vm_resolve_reachable_ip falls back to getGuestIPAddress"
    tcp_port_open() { return 1; }
    rc=0
    vm_resolve_reachable_ip "${fake_vmrun}" "dummy.vmx" "192.0.2.13" "198.51.100.13" "22" "auto" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "vm_resolve_reachable_ip returns 1 when no IP is reachable"

    # vm_wait_ssh success and timeout paths
    tcp_port_open() { [[ "$1" == "192.0.2.14" ]]; }
    rip="$(vm_wait_ssh "${fake_vmrun}" "clone-test-u2404ser64b" "dummy.vmx" "192.0.2.14" "" "22" "host" "3" 2> /dev/null)"
    assert_equals "192.0.2.14" "${rip}" "vm_wait_ssh returns reachable IP cleanly"
    tcp_port_open() { return 1; }
    rc=0
    vm_wait_ssh "${fake_vmrun}" "clone-test-u2404ser64b" "dummy.vmx" "192.0.2.14" "" "22" "host" "1" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "vm_wait_ssh times out cleanly when unreachable"

    # Closed port check
    rc=0
    tcp_port_open "127.0.0.1" "1" "1" || rc=$?
    assert_equals "1" "${rc}" "tcp_port_open returns 1 for closed local port"

    cleanup_test_sandbox "${sandbox}"
}

test_live_probes_helpers() {
    echo "=== Testing live_probes.sh Helpers ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    local saved_home="${HOME}"
    HOME="${sandbox}/home"
    mkdir -p "${HOME}/.ssh"
    chmod 700 "${HOME}/.ssh"
    printf 'DUMMY_KEY\n' > "${HOME}/.ssh/id_ed25519"
    chmod 600 "${HOME}/.ssh/id_ed25519"

    local rc=0
    probe_ssh_banner "127.0.0.1" "1" "1" || rc=$?
    assert_equals "1" "${rc}" "probe_ssh_banner returns 1 for closed local port"

    local kf=""
    INITIAL_SSH_KEY_PATH=""
    TARGET_ADMIN_SSH_PUBKEY_FILE=""
    kf="$(resolve_live_key_file)"
    assert_equals "${HOME}/.ssh/id_ed25519" "${kf}" "resolve_live_key_file discovers HOME/.ssh/id_ed25519"

    local live_opts=""
    SSH_EXTRA_OPTS=""
    live_opts="$(build_live_ssh_opts "2222" "${kf}")"
    assert_match 'IdentitiesOnly=yes' "${live_opts}" "build_live_ssh_opts includes IdentitiesOnly=yes"
    assert_match 'StrictHostKeyChecking=yes' "${live_opts}" "build_live_ssh_opts defaults to StrictHostKeyChecking=yes"

    SSH_EXTRA_OPTS='-o UserKnownHostsFile=/tmp/kh'
    live_opts="$(build_live_ssh_opts "2222" "${kf}")"
    assert_match 'UserKnownHostsFile=/tmp/kh' "${live_opts}" "build_live_ssh_opts splits SSH_EXTRA_OPTS via shlex"

    local free_port=""
    free_port="$(allocate_free_local_port)"
    assert_match '^[0-9]+$' "${free_port}" "allocate_free_local_port returns numeric ephemeral port"

    # resolve_live_key_file explicit INITIAL_SSH_KEY_PATH & TARGET_ADMIN_SSH_PUBKEY_FILE branches
    printf 'EXPLICIT\n' > "${sandbox}/custom_key"
    printf 'PUB\n' > "${sandbox}/custom_key.pub"
    INITIAL_SSH_KEY_PATH="${sandbox}/custom_key"
    assert_equals "${sandbox}/custom_key" "$(resolve_live_key_file)" "resolve_live_key_file prefers explicit INITIAL_SSH_KEY_PATH"
    INITIAL_SSH_KEY_PATH=""
    TARGET_ADMIN_SSH_PUBKEY_FILE="${sandbox}/custom_key.pub"
    assert_equals "${sandbox}/custom_key" "$(resolve_live_key_file)" "resolve_live_key_file derives key from TARGET_ADMIN_SSH_PUBKEY_FILE"

    # test_reverse_tcp_forwarding & test_local_tcp_forwarding with fake ssh on PATH
    local fake_ssh_dir="${sandbox}/ssh-bin"
    mkdir -p "${fake_ssh_dir}"
    cat << 'SH' > "${fake_ssh_dir}/ssh"
#!/bin/bash
exit "${FAKE_SSH_RC:-0}"
SH
    chmod +x "${fake_ssh_dir}/ssh"
    local old_path="${PATH}"
    SERVER_IP="127.0.0.1"
    TARGET_SSH_PORT="2222"
    SSH_EXTRA_OPTS=""
    ACTIVE_TUNNEL_PID=""
    cleanup_tunnel() {
        if [[ -n "${ACTIVE_TUNNEL_PID:-}" ]]; then
            kill "${ACTIVE_TUNNEL_PID}" 2> /dev/null || true
            wait "${ACTIVE_TUNNEL_PID}" 2> /dev/null || true
            ACTIVE_TUNNEL_PID=""
        fi
    }
    rc=0
    (
        export PATH="${fake_ssh_dir}:${old_path}"
        FAKE_SSH_RC=0 test_reverse_tcp_forwarding "secadmin" "${kf}"
    ) || rc=$?
    assert_equals "0" "${rc}" "test_reverse_tcp_forwarding succeeds when ssh exits 0"
    rc=0
    (
        export PATH="${fake_ssh_dir}:${old_path}"
        FAKE_SSH_RC=1 test_reverse_tcp_forwarding "secadmin" "${kf}"
    ) || rc=$?
    assert_equals "1" "${rc}" "test_reverse_tcp_forwarding fails when ssh exits 1"
    rc=0
    (
        export PATH="${fake_ssh_dir}:${old_path}"
        FAKE_SSH_RC=1 test_local_tcp_forwarding "secadmin" "${kf}"
    ) || rc=$?
    assert_equals "1" "${rc}" "test_local_tcp_forwarding returns 1 when tunnel exits early"

    HOME="${saved_home}"
    cleanup_test_sandbox "${sandbox}"
}

main() {
    test_workflow_pr_helpers
    test_vmware_ctl_with_fake_vmrun
    test_live_probes_helpers

    echo ""
    echo "Workflow & VMware Unit Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
