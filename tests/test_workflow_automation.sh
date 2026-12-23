#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_workflow_automation.sh
# Purpose: Unit tests for Russian doc localization checks (sync-docs.sh),
#          dev-workflow.sh CLI validation & --dry-run flows, pre-tool-check.sh,
#          and release-version.sh argument/branch guards.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

test_sync_docs_russian_localization() {
    echo "=== Running sync-docs.sh & Russian Localization Verification Tests ==="

    local sync_script="${REPO_ROOT}/.agents/scripts/sync-docs.sh"
    local ru_map="${REPO_ROOT}/.agents/knowledge/server-conf-descriptions-ru.json"
    local out=""
    local rc=0

    assert_file_exists "${ru_map}" "server-conf-descriptions-ru.json exists"

    out="$("${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "sync-docs.sh --check passes on repository docs"
    assert_match "localized in README\.md and README_RU\.md" "${out}" \
        "sync-docs.sh --check confirms Russian localization"

    # Negative test: verify README_RU.md Section 3 contains *(пусто)* and no *(empty)*
    if grep -q '\*(empty)\*' "${REPO_ROOT}/README_RU.md"; then
        log_test_fail "README_RU.md has no untranslated *(empty)* markers" "Found *(empty)* in README_RU.md"
    else
        log_test_pass "README_RU.md has no untranslated *(empty)* markers"
    fi

    # Verify audit-doc-sync.sh checks --verify, --phase, --reset-host-keys
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/audit-doc-sync.sh" 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "audit-doc-sync.sh passes on repository"

    # Isolated negative fixture tests for sync-docs.sh --check
    local sandbox
    sandbox="$(create_test_sandbox)"
    mkdir -p "${sandbox}/config" "${sandbox}/.agents/knowledge"
    cp "${REPO_ROOT}/config/server.conf.example" "${sandbox}/config/server.conf.example"
    cp "${ru_map}" "${sandbox}/.agents/knowledge/server-conf-descriptions-ru.json"
    cp "${REPO_ROOT}/README.md" "${sandbox}/README.md"
    cp "${REPO_ROOT}/README_RU.md" "${sandbox}/README_RU.md"

    # Case A: untranslated *(empty)* marker in README_RU.md fails --check
    python3 -c '
p = "'"${sandbox}"'/README_RU.md"
txt = open(p, encoding="utf-8").read().replace("*(пусто)*", "*(empty)*", 1)
open(p, "w", encoding="utf-8").write(txt)
'
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README_RU.md contains *(empty)*"
    assert_match "untranslated" "${out}" "sync-docs.sh --check reports untranslated *(empty)* marker"

    # Case B: raw English description in README_RU.md fails --check
    cp "${REPO_ROOT}/README_RU.md" "${sandbox}/README_RU.md"
    python3 -c '
import re
p = "'"${sandbox}"'/README_RU.md"
bt = chr(96)
txt = open(p, encoding="utf-8").read()
txt = re.sub(rf"(\| {bt}BACKUP_RETENTION_DAYS{bt} \| {bt}30{bt} \| )[^|]+(\|)", r"\1Retention duration for snapshots in days. \2", txt, count=1)
open(p, "w", encoding="utf-8").write(txt)
'
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README_RU.md contains raw English description"

    # Case C: sync-docs.sh --sync preserves literal backslashes (\1, \n) and pipes (|) via lambda replacement
    python3 -c '
import json
p = "'"${sandbox}"'/.agents/knowledge/server-conf-descriptions-ru.json"
d = json.load(open(p, encoding="utf-8"))
d["BACKUP_RETENTION_DAYS"] = r"Срок хранения (тест \1 | \n) в днях."
json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
'
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --sync 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "sync-docs.sh --sync handles backslashes and pipes safely"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "sync-docs.sh --check passes after backslash/pipe sync"
    if grep -Fq '(тест \1 \| \n)' "${sandbox}/README_RU.md"; then
        log_test_pass "sync-docs.sh --sync preserves literal \\1, escaped pipe, and newline escape"
    else
        log_test_fail "sync-docs.sh --sync preserves literal \\1, escaped pipe, and newline escape" "Pattern not found in README_RU.md"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_dev_workflow_cli_and_dry_run() {
    echo "=== Running dev-workflow.sh CLI Validation & --dry-run Tests ==="

    local wf_script="${REPO_ROOT}/.agents/scripts/dev-workflow.sh"
    local out=""
    local rc=0

    # Help flag
    rc=0
    out="$("${wf_script}" --help 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh --help exits 0"
    assert_match "Usage:" "${out}" "dev-workflow.sh --help prints usage"

    # Missing subcommand
    rc=0
    out="$("${wf_script}" 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh without arguments exits 3"

    # Unknown option
    rc=0
    out="$("${wf_script}" check -z 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh check -z exits 3"

    # worktree-new missing --branch
    rc=0
    out="$("${wf_script}" worktree-new 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh worktree-new without --branch exits 3"

    # worktree-new rejects protected branches
    rc=0
    out="$("${wf_script}" worktree-new --branch main 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "dev-workflow.sh worktree-new rejects branch 'main'"

    # worktree-new --dry-run
    rc=0
    out="$("${wf_script}" worktree-new --branch feat/sample-test --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh worktree-new --dry-run exits 0"
    assert_match "worktree add -b 'feat/sample-test'" "${out}" "worktree-new --dry-run previews git worktree add"
    assert_match "install-git-hooks\.sh" "${out}" "worktree-new --dry-run previews hook installation"

    # check --dry-run & --fix --dry-run
    rc=0
    out="$("${wf_script}" check --fix --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh check --fix --dry-run exits 0"
    assert_match "format-code\.sh --fix" "${out}" "check --fix --dry-run previews format-code.sh --fix"
    assert_match "sync-docs\.sh --sync" "${out}" "check --fix --dry-run previews sync-docs.sh --sync"
    assert_match "run_tests\.sh" "${out}" "check --dry-run previews tests/run_tests.sh"

    # pr-develop --dry-run
    rc=0
    out="$("${wf_script}" pr-develop --auto-squash --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh pr-develop --auto-squash --dry-run exits 0"
    assert_match "gh pr create --base develop" "${out}" "pr-develop --dry-run previews PR creation to develop"
    assert_match "gh pr merge --auto --squash" "${out}" "pr-develop --auto-squash --dry-run previews auto-squash"

    # release-pr missing/invalid --bump
    rc=0
    out="$("${wf_script}" release-pr 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh release-pr without --bump exits 3"

    rc=0
    out="$("${wf_script}" release-pr --bump invalid 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh release-pr --bump invalid exits 3"

    # release-pr --dry-run
    rc=0
    out="$("${wf_script}" release-pr --bump patch --reuse-valid-matrix --snapshot-revert --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh release-pr --dry-run exits 0"
    assert_match "run-docker-matrix\.sh --record" "${out}" "release-pr --dry-run previews docker matrix"
    assert_match "run-vmware-matrix\.sh --snapshot-revert" "${out}" "release-pr --dry-run respects --snapshot-revert"
    assert_match "release-version\.sh --bump patch" "${out}" "release-pr --dry-run previews release-version.sh bump"
    assert_match "gh pr create --base main --head develop" "${out}" "release-pr --dry-run previews Release PR develop -> main"
}

test_release_and_hook_guards() {
    echo "=== Running release-version.sh & pre-tool-check.sh Guard Tests ==="

    local rel_script="${REPO_ROOT}/.agents/scripts/release-version.sh"
    local hook_script="${REPO_ROOT}/.agents/hooks/pre-tool-check.sh"
    local out=""
    local rc=0

    # release-version.sh missing args
    rc=0
    out="$("${rel_script}" --bump 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "release-version.sh --bump without arg exits 3"

    rc=0
    out="$("${rel_script}" --set 2>&1)" || rc=$?
    assert_equals "3" "${rc}" "release-version.sh --set without arg exits 3"

    # release-version.sh blocks --tag on non-main branch
    local curr_branch=""
    curr_branch="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
    if [[ "${curr_branch}" != "main" ]]; then
        rc=0
        out="$("${rel_script}" --tag 2>&1)" || rc=$?
        assert_equals "1" "${rc}" "release-version.sh --tag blocked on non-main branch '${curr_branch}'"
    fi

    # pre-tool-check.sh blocks refspec pushes targeting main when gatekeeper fails
    if ! "${REPO_ROOT}/.agents/scripts/gatekeeper-main.sh" --branch main > /dev/null 2>&1; then
        local cmd
        for cmd in \
            "git push origin HEAD:main" \
            "git push origin develop:main" \
            "git push --force origin +develop:refs/heads/main"; do
            local payload=""
            payload="$(python3 -c 'import json,sys; print(json.dumps({"toolCall":{"args":{"CommandLine":sys.argv[1]}}}))' "${cmd}")"
            out="$(printf '%s' "${payload}" | "${hook_script}")"
            assert_match '"decision": "deny"' "${out}" "pre-tool-check.sh denies '${cmd}'"
        done
    else
        log_test_pass "pre-tool-check.sh refspec check skipped because active tree passes gatekeeper"
    fi

    # pre-tool-check.sh allows push to develop
    local allow_payload=""
    allow_payload="$(python3 -c 'import json; print(json.dumps({"toolCall":{"args":{"CommandLine":"git push origin develop"}}}))')"
    out="$(printf '%s' "${allow_payload}" | "${hook_script}")"
    assert_match '"decision": "allow"' "${out}" "pre-tool-check.sh allows 'git push origin develop'"

    # Isolated synthetic git repo test for release-version.sh (--bump, Conventional Commits, \1 safety, dirty index, main guard)
    local git_sandbox
    git_sandbox="$(create_test_sandbox)"
    git -C "${git_sandbox}" init -b develop > /dev/null 2>&1
    git -C "${git_sandbox}" config user.name "Test Bot"
    git -C "${git_sandbox}" config user.email "test@example.com"
    git -C "${git_sandbox}" config commit.gpgSign false
    git -C "${git_sandbox}" config tag.gpgSign false
    echo "2.0.0" > "${git_sandbox}/VERSION"
    cat << 'EOF' > "${git_sandbox}/CHANGELOG.md"
# Changelog

## [2.0.0] - 2026-11-30

### Summary
- Initial v2.0.0 release.
EOF
    git -C "${git_sandbox}" add VERSION CHANGELOG.md
    git -C "${git_sandbox}" commit -m "chore: initial release" > /dev/null 2>&1
    git -C "${git_sandbox}" tag -a "v2.0.0" -m "Release v2.0.0"

    echo "a" > "${git_sandbox}/f1.txt" && git -C "${git_sandbox}" add f1.txt && git -C "${git_sandbox}" commit -m "feat(ssh): add repeat profile" > /dev/null 2>&1
    echo "b" > "${git_sandbox}/f2.txt" && git -C "${git_sandbox}" add f2.txt && git -C "${git_sandbox}" commit -m 'fix(regex): escape \1 backreference cleanly' > /dev/null 2>&1
    echo "c" > "${git_sandbox}/f3.txt" && git -C "${git_sandbox}" add f3.txt && git -C "${git_sandbox}" commit -m "security: enforce BatchMode=yes" > /dev/null 2>&1
    echo "d" > "${git_sandbox}/f4.txt" && git -C "${git_sandbox}" add f4.txt && git -C "${git_sandbox}" commit -m "docs: translate Russian table" > /dev/null 2>&1

    rc=0
    out="$(RELEASE_REPO_ROOT="${git_sandbox}" "${rel_script}" --bump minor 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "release-version.sh --bump minor succeeds in synthetic git repo"
    assert_equals "2.1.0" "$(tr -d '[:space:]' < "${git_sandbox}/VERSION")" "release-version.sh --bump minor updates VERSION to 2.1.0"
    local cl_content
    cl_content="$(< "${git_sandbox}/CHANGELOG.md")"
    assert_match '### Features' "${cl_content}" "CHANGELOG.md groups feat commits under Features"
    assert_match '### Fixed' "${cl_content}" "CHANGELOG.md groups fix commits under Fixed"
    assert_match '### Security' "${cl_content}" "CHANGELOG.md groups security commits under Security"
    assert_match '### Documentation' "${cl_content}" "CHANGELOG.md groups docs commits under Documentation"
    assert_match 'escape \\1 backreference' "${cl_content}" "CHANGELOG.md preserves backslash \\1 literally"

    # Dirty index check: unrelated staged file must abort bump
    echo "dirty" > "${git_sandbox}/unrelated.txt"
    git -C "${git_sandbox}" add unrelated.txt
    rc=0
    out="$(RELEASE_REPO_ROOT="${git_sandbox}" "${rel_script}" --bump patch 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "release-version.sh --bump refuses unrelated staged changes"
    assert_match "unrelated staged changes" "${out}" "release-version.sh reports unrelated staged index files"
    git -C "${git_sandbox}" reset HEAD unrelated.txt > /dev/null 2>&1

    # Main branch guard: --bump blocked on main
    git -C "${git_sandbox}" checkout -b main > /dev/null 2>&1
    rc=0
    out="$(RELEASE_REPO_ROOT="${git_sandbox}" "${rel_script}" --bump patch 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "release-version.sh --bump blocked on branch 'main'"

    cleanup_test_sandbox "${git_sandbox}"
}

run_resolve_gh_profile_case() {
    local target_home="$1"
    local repo_path="$2"
    local custom_dir="${3:-}"
    local custom_token="${4:-}"
    HOME="${target_home}" bash -c '
        unset GH_CONFIG_DIR GH_TOKEN
        [[ -n "$3" ]] && export GH_CONFIG_DIR="$3"
        [[ -n "$4" ]] && export GH_TOKEN="$4"
        source "$1/.agents/scripts/lib/common.sh"
        resolve_gh_config_dir "$2"
        printf "%s" "${GH_CONFIG_DIR:-}"
    ' _ "${REPO_ROOT}" "${repo_path}" "${custom_dir}" "${custom_token}"
}

test_resolve_gh_config_dir() {
    echo "=== Running resolve_gh_config_dir Isolated Profile Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local fake_home="${sandbox}/home"
    local main_repo="${sandbox}/sample-repo"
    local wt_dir="${sandbox}/wt-feature"
    local expected_profile_dir="${fake_home}/.config/gh-profiles/sample-repo"
    mkdir -p "${expected_profile_dir}" "${main_repo}"

    git -C "${main_repo}" init -b develop > /dev/null 2>&1
    git -C "${main_repo}" config user.name "Test Bot"
    git -C "${main_repo}" config user.email "test@example.com"
    git -C "${main_repo}" config commit.gpgSign false
    git -C "${main_repo}" config tag.gpgSign false
    echo "x" > "${main_repo}/README.md"
    git -C "${main_repo}" add README.md
    git -C "${main_repo}" commit -m "chore: init" > /dev/null 2>&1
    git -C "${main_repo}" worktree add -b feat/test-wt "${wt_dir}" > /dev/null 2>&1

    # Case 1: Main checkout resolves isolated profile automatically
    local resolved_main=""
    resolved_main="$(run_resolve_gh_profile_case "${fake_home}" "${main_repo}")"
    assert_equals "${expected_profile_dir}" "${resolved_main}" \
        "resolve_gh_config_dir resolves profile from main checkout"

    # Case 2: Linked worktree resolves canonical repo name via --git-common-dir
    local resolved_wt=""
    resolved_wt="$(run_resolve_gh_profile_case "${fake_home}" "${wt_dir}")"
    assert_equals "${expected_profile_dir}" "${resolved_wt}" \
        "resolve_gh_config_dir resolves canonical repo profile from worktree"

    # Case 3: Existing GH_CONFIG_DIR is respected
    local resolved_override=""
    resolved_override="$(run_resolve_gh_profile_case "${fake_home}" "${wt_dir}" "${sandbox}/custom-gh")"
    assert_equals "${sandbox}/custom-gh" "${resolved_override}" \
        "resolve_gh_config_dir preserves caller GH_CONFIG_DIR"

    # Case 4: Existing GH_TOKEN skips GH_CONFIG_DIR override
    local resolved_token=""
    resolved_token="$(run_resolve_gh_profile_case "${fake_home}" "${wt_dir}" "" "dummy-token-for-unit-test")"
    assert_equals "" "${resolved_token}" \
        "resolve_gh_config_dir leaves GH_CONFIG_DIR unset when GH_TOKEN is set"

    # Case 5: Missing profile directory leaves GH_CONFIG_DIR unset
    local other_repo="${sandbox}/unconfigured-repo"
    mkdir -p "${other_repo}"
    git -C "${other_repo}" init -b develop > /dev/null 2>&1
    local resolved_missing=""
    resolved_missing="$(run_resolve_gh_profile_case "${fake_home}" "${other_repo}")"
    assert_equals "" "${resolved_missing}" \
        "resolve_gh_config_dir leaves GH_CONFIG_DIR unset when no profile exists"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

main() {
    test_sync_docs_russian_localization
    test_dev_workflow_cli_and_dry_run
    test_release_and_hook_guards
    test_resolve_gh_config_dir

    echo ""
    echo "Workflow Automation Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    if ((TEST_FAILED > 0)); then
        exit 1
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
