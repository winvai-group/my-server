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

    # Negative test: verify README_RU.md Section 2 contains *(пусто)* and no *(empty)*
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
    python3 - "${sandbox}/README_RU.md" << 'PYEOF'
import sys

p = sys.argv[1]
txt = open(p, encoding="utf-8").read().replace("*(пусто)*", "*(empty)*", 1)
open(p, "w", encoding="utf-8").write(txt)
PYEOF
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README_RU.md contains *(empty)*"
    assert_match "untranslated" "${out}" "sync-docs.sh --check reports untranslated *(empty)* marker"

    # Case B: raw English description in README_RU.md fails --check
    cp "${REPO_ROOT}/README_RU.md" "${sandbox}/README_RU.md"
    python3 - "${sandbox}/README_RU.md" << 'PYEOF'
import re
import sys

p = sys.argv[1]
bt = chr(96)
txt = open(p, encoding="utf-8").read()
txt = re.sub(rf"(\| {bt}BACKUP_RETENTION_DAYS{bt} \| {bt}30{bt} \| )[^|]+(\|)", r"\1Retention duration for snapshots in days. \2", txt, count=1)
open(p, "w", encoding="utf-8").write(txt)
PYEOF
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README_RU.md contains raw English description"

    # Case C: sync-docs.sh --sync preserves literal backslashes (\1, \n) and pipes (|) via lambda replacement
    python3 - "${sandbox}/.agents/knowledge/server-conf-descriptions-ru.json" << 'PYEOF'
import json
import sys

p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
d["BACKUP_RETENTION_DAYS"] = r"Срок хранения (тест \1 | \n) в днях."
json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PYEOF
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

    # Restore clean fixtures for README.md strict validation negative tests
    cp "${ru_map}" "${sandbox}/.agents/knowledge/server-conf-descriptions-ru.json"
    cp "${REPO_ROOT}/README.md" "${sandbox}/README.md"
    cp "${REPO_ROOT}/README_RU.md" "${sandbox}/README_RU.md"
    local bt
    bt="$(printf '\x60')"

    # Case D: tampered default value in README.md fails --check
    sed "s/| ${bt}TARGET_SSH_PORT${bt} | ${bt}2222${bt} |/| ${bt}TARGET_SSH_PORT${bt} | ${bt}9999${bt} |/" "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md default value mismatches"
    assert_match "README\.md Section 2 default for 'TARGET_SSH_PORT' mismatch" "${out}" \
        "sync-docs.sh --check reports mismatched README.md default"

    # Case E: tampered description in README.md fails --check
    sed "s/| ${bt}TARGET_SSH_PORT${bt} | ${bt}2222${bt} | [^|]* |/| ${bt}TARGET_SSH_PORT${bt} | ${bt}2222${bt} | Tampered description |/" "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md description mismatches"
    assert_match "README\.md Section 2 description for 'TARGET_SSH_PORT' mismatch" "${out}" \
        "sync-docs.sh --check reports mismatched README.md description"

    # Case F: Russian *(пусто)* marker inside README.md fails --check
    sed 's/\*(empty)\*/\*(пусто)\*/' "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md contains *(пусто)*"
    assert_match "Russian '\*\(пусто\)\*'" "${out}" \
        "sync-docs.sh --check reports Russian empty marker in README.md"

    # Case G: missing row in README.md table fails --check (even if variable name exists elsewhere)
    grep -v "^| ${bt}ENABLE_HOST_NGINX${bt} |" "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md table drops a row"
    assert_match "README\.md Section 2 table is missing row for 'ENABLE_HOST_NGINX'" "${out}" \
        "sync-docs.sh --check reports missing README.md table row"

    # Case H: extra/stale row in README.md table fails --check
    awk -v bt="${bt}" '/<!-- END_SERVER_CONF_VARS -->/{print "| " bt "OBSOLETE_FAKE_VAR" bt " | " bt "1" bt " | Stale row |"} {print}' "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md table contains stale row"
    assert_match "stale/undocumented row for 'OBSOLETE_FAKE_VAR'" "${out}" \
        "sync-docs.sh --check reports extra stale row in README.md"

    # Case I: duplicate row in README.md table fails --check
    awk -v bt="${bt}" '/<!-- END_SERVER_CONF_VARS -->/{print "| " bt "TARGET_SSH_PORT" bt " | " bt "2222" bt " | Duplicate row |"} {print}' "${REPO_ROOT}/README.md" > "${sandbox}/README.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README.md table contains duplicate row"
    assert_match "duplicate row for 'TARGET_SSH_PORT'" "${out}" \
        "sync-docs.sh --check reports duplicate row in README.md"

    # Case J: extra/stale row in README_RU.md table fails --check
    cp "${REPO_ROOT}/README.md" "${sandbox}/README.md"
    awk -v bt="${bt}" '/<!-- END_SERVER_CONF_VARS -->/{print "| " bt "OBSOLETE_FAKE_RU_VAR" bt " | " bt "1" bt " | Устаревшая строка |"} {print}' "${REPO_ROOT}/README_RU.md" > "${sandbox}/README_RU.md"
    rc=0
    out="$(SYNC_DOCS_REPO_ROOT="${sandbox}" "${sync_script}" --check 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "sync-docs.sh --check fails when README_RU.md table contains stale row"
    assert_match "stale/undocumented row for 'OBSOLETE_FAKE_RU_VAR'" "${out}" \
        "sync-docs.sh --check reports extra stale row in README_RU.md"

    cleanup_test_sandbox "${sandbox}"
}

test_audit_leakage_scanner() {
    echo "=== Running audit-magic-numbers.sh Leakage Scanner Negative Tests ==="

    local audit_script="${REPO_ROOT}/.agents/scripts/audit-magic-numbers.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    local synth_provider="Admin""VPS"
    local synth_ws="On this ""workstation"
    local synth_gh_profile="gh-profiles/""my-server"
    local synth_legacy_profile="supabase""-stack"
    local synth_rfc1918_ip="192.168"".1.10"
    mkdir -p "${sandbox}/.agents/rules" "${sandbox}/docs"
    printf 'Zero Magic Numbers via server.conf\n' > "${sandbox}/README.md"
    printf 'Политика отсутствия магических чисел через server.conf\n' > "${sandbox}/README_RU.md"
    printf "Set GH_CONFIG_DIR=\"\${HOME}/.config/gh-profiles/<repo>\" and SERVER_IP=203.0.113.10.\n" > "${sandbox}/.agents/rules/09-gh-cli-auth.md"
    git -C "${sandbox}" init -b develop > /dev/null 2>&1
    git -C "${sandbox}" add README.md README_RU.md .agents/rules/09-gh-cli-auth.md > /dev/null 2>&1

    local out=""
    local rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "audit-magic-numbers.sh passes clean sandbox repo"

    # Untracked file containing forbidden provider token must fail audit
    printf 'Legacy provider note: %s\n' "${synth_provider}" > "${sandbox}/docs/untracked_note.md"
    rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "audit-magic-numbers.sh fails on untracked file containing forbidden provider token"
    assert_match "leakage token" "${out}" "audit-magic-numbers.sh classifies forbidden provider token as leakage"
    assert_match "untracked_note\.md" "${out}" "audit-magic-numbers.sh reports offending untracked file"

    # Rule 09 leakage phrase must fail even inside .agents/rules/09-gh-cli-auth.md
    rm -f "${sandbox}/docs/untracked_note.md"
    printf 'Configured %s only.\n' "${synth_ws,,}" > "${sandbox}/.agents/rules/09-gh-cli-auth.md"
    rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "audit-magic-numbers.sh fails on Rule 09 workstation phrase inside Rule 09"
    assert_match "leakage token" "${out}" "audit-magic-numbers.sh classifies Rule 09 phrase as leakage"
    assert_match "09-gh-cli-auth\.md" "${out}" "audit-magic-numbers.sh reports offending Rule 09 file"

    # Hardcoded gh profile name must fail audit
    printf 'Use %s directly.\n' "${synth_gh_profile}" > "${sandbox}/.agents/rules/09-gh-cli-auth.md"
    rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "audit-magic-numbers.sh fails on hardcoded gh profile name"
    assert_match "leakage token" "${out}" "audit-magic-numbers.sh classifies hardcoded gh profile name as leakage"
    assert_match "09-gh-cli-auth\.md" "${out}" "audit-magic-numbers.sh reports offending gh profile name"

    # RFC 1918 IP inside .agents/rules/ must fail audit (exemption dropped)
    printf 'Example: SERVER_IP=%s\n' "${synth_rfc1918_ip}" > "${sandbox}/.agents/rules/09-gh-cli-auth.md"
    rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "audit-magic-numbers.sh fails on RFC 1918 IP inside .agents/rules/"
    assert_match "Hardcoded IP literal" "${out}" "audit-magic-numbers.sh classifies RFC 1918 IP in rules as IP violation"
    assert_match "09-gh-cli-auth\.md" "${out}" "audit-magic-numbers.sh reports offending RFC 1918 IP in rules"

    # Legacy profile name must fail audit
    printf "Set GH_CONFIG_DIR=\"\${HOME}/.config/gh-profiles/<repo>\" and SERVER_IP=203.0.113.10.\n" > "${sandbox}/.agents/rules/09-gh-cli-auth.md"
    printf 'Legacy profile: %s\n' "${synth_legacy_profile}" > "${sandbox}/docs/legacy_profile.md"
    rc=0
    out="$(AUDIT_MAGIC_REPO_ROOT="${sandbox}" "${audit_script}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "audit-magic-numbers.sh fails on legacy profile token"
    assert_match "leakage token" "${out}" "audit-magic-numbers.sh classifies legacy profile token as leakage"
    assert_match "legacy_profile\.md" "${out}" "audit-magic-numbers.sh reports offending legacy profile file"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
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

    # release-pr --dry-run (PR-only flow via chore/release-v<NEW_VER> -> develop)
    rc=0
    out="$("${wf_script}" release-pr --bump patch --reuse-valid-matrix --snapshot-revert --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh release-pr --dry-run exits 0"
    assert_match "run-docker-matrix\.sh --profiles all --record" "${out}" "release-pr --dry-run previews docker matrix"
    assert_match "run-vmware-matrix\.sh --snapshot-revert" "${out}" "release-pr --dry-run respects --snapshot-revert"
    assert_match "os-matrix-state\.json\.asc" "${out}" "release-pr --dry-run previews detached signature check and staging"
    assert_match "sign-matrix-state\.sh" "${out}" "release-pr --dry-run mentions sign-matrix-state.sh operator step"
    assert_match "release-version\.sh --bump patch" "${out}" "release-pr --dry-run previews release-version.sh bump"
    assert_match "chore/release-v" "${out}" "release-pr --dry-run previews chore/release-v branch"
    assert_match "git (-C '[^']+' )?push -u origin 'chore/release-v" "${out}" "release-pr --dry-run previews push to chore/release-v"
    assert_match "gh pr create --base develop --head 'chore/release-v" "${out}" "release-pr --dry-run previews PR chore/release-v -> develop"
    if grep -Eq "git .*push .*origin develop" <<< "${out}"; then
        log_test_fail "release-pr --dry-run does NOT print direct push to develop" "Found direct push to develop"
    else
        log_test_pass "release-pr --dry-run does NOT print direct push to develop"
    fi

    # promote-main --dry-run
    rc=0
    out="$("${wf_script}" promote-main --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh promote-main --dry-run exits 0"
    assert_match "VERSION" "${out}" "promote-main --dry-run previews VERSION check"
    assert_match "CHANGELOG\.md" "${out}" "promote-main --dry-run previews CHANGELOG check"
    assert_match "gatekeeper-main\.sh --branch main" "${out}" "promote-main --dry-run previews gatekeeper check"
    assert_match "gh pr create --base main --head develop" "${out}" "promote-main --dry-run previews Release PR develop -> main"
    if grep -Eq "run-docker-matrix|run-vmware-matrix" <<< "${out}"; then
        log_test_fail "promote-main --dry-run does NOT trigger Docker/VMware rebuilds" "Found unexpected matrix invocation"
    else
        log_test_pass "promote-main --dry-run does NOT trigger Docker/VMware rebuilds"
    fi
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
            payload="$(
                python3 - "${cmd}" << 'PYEOF'
import json
import sys
print(json.dumps({"toolCall": {"args": {"CommandLine": sys.argv[1]}}}))
PYEOF
            )"
            out="$(printf '%s' "${payload}" | "${hook_script}")"
            assert_match '"decision": "deny"' "${out}" "pre-tool-check.sh denies '${cmd}'"
        done
    else
        log_test_pass "pre-tool-check.sh refspec check skipped because active tree passes gatekeeper"
    fi

    # pre-tool-check.sh allows push to develop
    local allow_payload=""
    allow_payload="$(
        python3 - << 'PYEOF'
import json
print(json.dumps({"toolCall": {"args": {"CommandLine": "git push origin develop"}}}))
PYEOF
    )"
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
    echo "0.1.0" > "${git_sandbox}/VERSION"
    cat << 'EOF' > "${git_sandbox}/CHANGELOG.md"
# Changelog

## [0.1.0] - 2026-11-30

### Summary
- Initial synthetic release.
EOF
    git -C "${git_sandbox}" add VERSION CHANGELOG.md
    git -C "${git_sandbox}" commit -m "chore: initial release" > /dev/null 2>&1
    git -C "${git_sandbox}" tag -a "v0.1.0" -m "Release v0.1.0"

    echo "a" > "${git_sandbox}/f1.txt" && git -C "${git_sandbox}" add f1.txt && git -C "${git_sandbox}" commit -m "feat(ssh): add repeat profile" > /dev/null 2>&1
    echo "b" > "${git_sandbox}/f2.txt" && git -C "${git_sandbox}" add f2.txt && git -C "${git_sandbox}" commit -m 'fix(regex): escape \1 backreference cleanly' > /dev/null 2>&1
    echo "c" > "${git_sandbox}/f3.txt" && git -C "${git_sandbox}" add f3.txt && git -C "${git_sandbox}" commit -m "security: enforce BatchMode=yes" > /dev/null 2>&1
    echo "d" > "${git_sandbox}/f4.txt" && git -C "${git_sandbox}" add f4.txt && git -C "${git_sandbox}" commit -m "docs: translate Russian table" > /dev/null 2>&1

    rc=0
    out="$(RELEASE_REPO_ROOT="${git_sandbox}" "${rel_script}" --bump minor 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "release-version.sh --bump minor succeeds in synthetic git repo"
    assert_equals "0.2.0" "$(tr -d '[:space:]' < "${git_sandbox}/VERSION")" "release-version.sh --bump minor updates VERSION to 0.2.0"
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

test_dual_branch_release_automation() {
    echo "=== Running Dual-Branch Release Automation Tests (collision, promote-main, CHANGELOG tag range) ==="

    local rel_script="${REPO_ROOT}/.agents/scripts/release-version.sh"
    local wf_lib="${REPO_ROOT}/.agents/scripts/lib/workflow_pr.sh"
    local common_lib="${REPO_ROOT}/.agents/scripts/lib/common.sh"
    local sandbox out rc
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    git -C "${sandbox}" init -b develop > /dev/null 2>&1
    git -C "${sandbox}" config user.name "Test Bot"
    git -C "${sandbox}" config user.email "test@example.com"
    git -C "${sandbox}" config commit.gpgSign false
    git -C "${sandbox}" config tag.gpgSign false
    echo "0.5.0" > "${sandbox}/VERSION"
    cat << 'EOF' > "${sandbox}/CHANGELOG.md"
# Changelog

## [0.5.0] - 2026-12-01

### Summary
- Release 0.5.0.
EOF
    git -C "${sandbox}" add VERSION CHANGELOG.md
    git -C "${sandbox}" commit -m "chore: base" > /dev/null 2>&1
    git -C "${sandbox}" branch main

    # Historical commit released in v0.5.1 via Merge Commit on main (NOT ancestor of develop)
    echo "old" > "${sandbox}/old.txt"
    git -C "${sandbox}" add old.txt
    git -C "${sandbox}" commit -m "fix(old): already released in v0.5.1" > /dev/null 2>&1
    local dev_before_merge
    dev_before_merge="$(git -C "${sandbox}" rev-parse HEAD)"

    git -C "${sandbox}" checkout main > /dev/null 2>&1
    git -C "${sandbox}" merge --no-ff -m "Merge develop for v0.5.1" develop > /dev/null 2>&1
    git -C "${sandbox}" tag -a "v0.5.1" -m "Release v0.5.1"

    # Continue on develop with one new commit (v0.5.1 is NOT an ancestor of develop)
    git -C "${sandbox}" checkout develop > /dev/null 2>&1
    echo "new" > "${sandbox}/new.txt"
    git -C "${sandbox}" add new.txt
    git -C "${sandbox}" commit -m "fix(ci): new change after v0.5.1" > /dev/null 2>&1

    # Verify --print-next does not mutate VERSION
    rc=0
    out="$(RELEASE_REPO_ROOT="${sandbox}" "${rel_script}" --print-next patch 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "release-version.sh --print-next patch exits 0"
    assert_equals "0.5.1" "${out}" "release-version.sh --print-next patch computes next version"
    assert_equals "0.5.0" "$(tr -d '[:space:]' < "${sandbox}/VERSION")" "--print-next leaves VERSION untouched"

    # Bump on chore/release-v0.5.2 from develop (set VERSION=0.5.1 first to simulate v0.5.1 release prep)
    git -C "${sandbox}" checkout -b chore/release-v0.5.2 > /dev/null 2>&1
    echo "0.5.1" > "${sandbox}/VERSION"
    git -C "${sandbox}" add VERSION
    git -C "${sandbox}" commit -m "chore(release): sync 0.5.1" > /dev/null 2>&1

    rc=0
    out="$(RELEASE_REPO_ROOT="${sandbox}" RELEASE_SKIP_FETCH_TAGS=true "${rel_script}" --bump patch 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "release-version.sh --bump patch succeeds on chore/release-v0.5.2"
    assert_equals "0.5.2" "$(tr -d '[:space:]' < "${sandbox}/VERSION")" "VERSION bumped to 0.5.2 on chore/release-v0.5.2"
    local section
    section="$(
        python3 - "${sandbox}/CHANGELOG.md" << 'PYEOF'
import re
import sys

txt = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"## \[0\.5\.2\][^\n]*\n(.*?)(?=\n## |\Z)", txt, re.DOTALL)
print(m.group(1).strip() if m else "")
PYEOF
    )"
    assert_match 'fix\(ci\): new change after v0\.5\.1' "${section}" "CHANGELOG [0.5.2] includes new commit after non-ancestor v0.5.1"
    if grep -q "already released in v0.5.1" <<< "${section}"; then
        log_test_fail "CHANGELOG [0.5.2] excludes commits already released in v0.5.1" "Found stale pre-v0.5.1 commit"
    else
        log_test_pass "CHANGELOG [0.5.2] excludes commits already released in v0.5.1"
    fi

    # Verify branch collision guard fails closed on existing local chore/release-v0.5.2 while leaving develop intact
    git -C "${sandbox}" checkout develop > /dev/null 2>&1
    local dev_before_guard
    dev_before_guard="$(git -C "${sandbox}" rev-parse develop)"
    rc=0
    out="$(
        bash -c 'source "$1"; source "$2"; assert_release_branch_absent "$3" "$4"' \
            _ "${common_lib}" "${wf_lib}" "${sandbox}" "chore/release-v0.5.2" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "assert_release_branch_absent fails closed when local branch exists"
    assert_match "already exists locally" "${out}" "assert_release_branch_absent prints actionable remediation"
    assert_equals "${dev_before_guard}" "$(git -C "${sandbox}" rev-parse develop)" "local develop stays untouched on branch collision"

    # Verify promote-main fails closed on non-develop branch
    git -C "${sandbox}" checkout chore/release-v0.5.2 > /dev/null 2>&1
    rc=0
    out="$(
        bash -c 'source "$1"; source "$2"; execute_promote_main_flow "$3" "$4" "false"' \
            _ "${common_lib}" "${wf_lib}" "${sandbox}" "${REPO_ROOT}/.agents/scripts" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_promote_main_flow fails closed outside branch 'develop'"
    assert_match "must be executed from branch 'develop'" "${out}" "execute_promote_main_flow explains branch requirement"

    # Verify promote-main fails closed on dirty working tree on develop
    git -C "${sandbox}" checkout develop > /dev/null 2>&1
    echo "dirty" > "${sandbox}/dirty.txt"
    rc=0
    out="$(
        bash -c 'source "$1"; source "$2"; execute_promote_main_flow "$3" "$4" "false"' \
            _ "${common_lib}" "${wf_lib}" "${sandbox}" "${REPO_ROOT}/.agents/scripts" 2>&1
    )" || rc=$?
    assert_equals "1" "${rc}" "execute_promote_main_flow fails closed on dirty working tree"
    assert_match "dirty" "${out}" "execute_promote_main_flow explains dirty tree error"
    rm -f "${sandbox}/dirty.txt"

    # Sanity check unused variable suppression
    : "${dev_before_merge}"

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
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
    test_audit_leakage_scanner
    test_dev_workflow_cli_and_dry_run
    test_release_and_hook_guards
    test_dual_branch_release_automation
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
