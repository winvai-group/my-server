#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/workflow_pr.sh
# Purpose: PR body builders and matrix state helpers for dev-workflow.sh.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_WORKFLOW_PR_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_WORKFLOW_PR_LOADED=1

has_valid_vmware_pass() {
    local repo_root="$1"
    python3 - "${repo_root}" << 'PYEOF'
import json
import os
import shutil
import subprocess
import sys

BASH_BIN = shutil.which("bash") or "/bin/bash"
repo = sys.argv[1]
state_path = os.path.join(repo, ".agents/knowledge/os-matrix-state.json")
manifest_path = os.environ.get(
    "MATRIX_PROFILES_MANIFEST",
    os.path.join(repo, ".agents/knowledge/matrix-profiles.json"),
)
if not os.path.isfile(state_path) or not os.path.isfile(manifest_path):
    sys.exit(1)
res = subprocess.run(  # noqa: S603  # justified: resolved bash binary with fixed sourcing command, shell=False
    [BASH_BIN, "-c", 'source "$1/.agents/scripts/lib/os_matrix_def.sh" && compute_code_tree_hash "$1"', "_", repo],
    capture_output=True, text=True
)
if res.returncode != 0:
    sys.exit(1)
active_hash = res.stdout.strip()
with open(manifest_path, "r", encoding="utf-8") as mf:
    req_profiles = json.load(mf).get("required_profiles", [])
if not req_profiles:
    sys.exit(1)
with open(state_path, "r", encoding="utf-8") as f:
    data = json.load(f)
targets = data.get("targets", {})
for t in ("ubuntu-24.04", "ubuntu-26.04"):
    profiles = targets.get(t, {}).get("real_host_e2e", {}).get("profiles")
    if not isinstance(profiles, dict):
        sys.exit(1)
    for pid in req_profiles:
        r = profiles.get(pid, {})
        if (
            r.get("status") != "PASS"
            or r.get("tested") is not True
            or r.get("code_tree_hash") != active_hash
            or r.get("verify_reboot") is not True
            or r.get("verify_live") is not True
        ):
            sys.exit(1)
sys.exit(0)
PYEOF
}

update_github_pr() {
    local pr_url="$1"
    local pr_body="$2"
    local pr_title="${3:-}"

    if [[ "${pr_url}" =~ ^https?://[^/]+/([^/]+/[^/]+)/pull/([0-9]+)$ ]]; then
        local owner_repo="${BASH_REMATCH[1]}"
        local pr_num="${BASH_REMATCH[2]}"
        local api_args=(-X PATCH "repos/${owner_repo}/pulls/${pr_num}" --silent -f "body=${pr_body}")
        if [[ -n "${pr_title}" ]]; then
            api_args+=(-f "title=${pr_title}")
        fi
        if timeout 15s gh api "${api_args[@]}"; then
            return 0
        fi
    fi

    if [[ -n "${pr_title}" ]]; then
        timeout 15s gh pr edit "${pr_url}" --title "${pr_title}" --body "${pr_body}"
    else
        timeout 15s gh pr edit "${pr_url}" --body "${pr_body}"
    fi
}

build_develop_pr_body() {
    local branch="$1"
    local bt
    bt="$(printf '\x60')"
    cat << EOF
## Description
Automated integration PR from ${bt}${branch}${bt} into ${bt}develop${bt}.

## Target Branch & Type of Change
- [x] **Integration PR (${bt}worktree/*${bt} -> ${bt}develop${bt})** — Squash & Merge, auto-delete source branch

## Production Invariants & Integration Checklist (${bt}-> develop${bt})
- [x] **Zero Magic Numbers**: ${bt}.agents/scripts/audit-magic-numbers.sh${bt} passed.
- [x] **Documentation Sync**: ${bt}README.md${bt} & ${bt}README_RU.md${bt} verified (${bt}.agents/scripts/audit-doc-sync.sh${bt} & ${bt}sync-docs.sh --check${bt}).
- [x] **Lint & Unit Tests**: ${bt}make check${bt} (${bt}lint${bt}, ${bt}test${bt}, ${bt}audit${bt}, ${bt}audit-secrets${bt}) passed locally.
- [ ] **Ubuntu 24.04 & 26.04 Docker Smoke & Unit Gate** (GitHub Actions ${bt}CI Quality Gate${bt}).
EOF
}

extract_release_notes_from_changelog() {
    local changelog_path="$1"
    local version="$2"
    python3 - "${changelog_path}" "${version}" << 'PYEOF'
import re
import sys
cl_path, ver = sys.argv[1:3]
with open(cl_path, "r", encoding="utf-8") as f:
    content = f.read()
m = re.search(rf"##\s+\[?v?{re.escape(ver)}(?:\]|\s|$)[^\n]*\n(.*?)(?=\n##\s+|\Z)", content, re.DOTALL)
if not m:
    sys.stderr.write(f"ERROR: No release notes entry found for version {ver} in {cl_path}\n")
    sys.exit(1)
print(m.group(1).strip())
PYEOF
}

build_release_prep_pr_body() {
    local repo_root="$1"
    local script_dir="$2"
    local version="$3"
    local release_branch="$4"
    local bt
    bt="$(printf '\x60')"
    local fence="${bt}${bt}${bt}"

    local gate_summary=""
    gate_summary="$("${script_dir}/gatekeeper-main.sh" --summary 2> /dev/null || true)"
    local notes=""
    notes="$(extract_release_notes_from_changelog "${repo_root}/CHANGELOG.md" "${version}")"
    local tree_hash=""
    tree_hash="$(
        source "${script_dir}/lib/os_matrix_def.sh"
        compute_code_tree_hash "${repo_root}" "HEAD"
    )"

    cat << EOF
## Release Preparation: ${bt}${release_branch}${bt} -> ${bt}develop${bt} (v${version})

Active ${bt}code_tree_hash${bt}: ${bt}${tree_hash}${bt}

### Included Changes (from ${bt}CHANGELOG.md${bt})
${notes}

### Main Branch Gatekeeper Status
${fence}
${gate_summary}
${fence}

### Release Preparation Checklist (${bt}-> develop${bt})
- [x] **Unified Quality Gate**: ${bt}dev-workflow.sh check${bt} passed.
- [x] **Ubuntu 24.04 & 26.04 Docker Matrix**: ${bt}run-docker-matrix.sh --profiles all --record${bt} passed (8/8).
- [x] **Ubuntu 24.04 & 26.04 VMware E2E**: Sequential ${bt}real_host_e2e${bt} (4 profiles, reboot + live) verified (8/8).
- [x] **SemVer & Changelog**: ${bt}VERSION${bt} (${bt}${version}${bt}) and ${bt}CHANGELOG.md${bt} updated via ${bt}release-version.sh --bump${bt}.
- [x] **Gatekeeper Clearance**: ${bt}gatekeeper-main.sh --branch main --commit HEAD${bt} returned PASS.
- [ ] **Squash & Merge into ${bt}develop${bt}**, then run ${bt}make promote-main${bt} (${bt}dev-workflow.sh promote-main${bt}) to open the Release PR ${bt}develop -> main${bt}.
EOF
}

assert_release_branch_absent() {
    local repo_root="$1"
    local release_branch="$2"

    if git -C "${repo_root}" show-ref --verify --quiet "refs/heads/${release_branch}"; then
        log_fatal "Release branch '${release_branch}' already exists locally. Inspect it, close any stale PR, and delete it ('git branch -D ${release_branch}') before retrying."
    fi

    if git -C "${repo_root}" remote get-url origin > /dev/null 2>&1; then
        local ls_rc=0
        timeout 15s git -C "${repo_root}" ls-remote --exit-code --heads origin "${release_branch}" > /dev/null 2>&1 || ls_rc=$?
        if [[ "${ls_rc}" -eq 0 ]]; then
            log_fatal "Release branch '${release_branch}' already exists on 'origin'. Inspect it, close any stale PR, and delete it ('git push origin --delete ${release_branch}') before retrying."
        elif [[ "${ls_rc}" -ne 2 ]]; then
            log_fatal "Unable to verify remote branch '${release_branch}' on 'origin' (git ls-remote exit=${ls_rc}). Aborting fail-closed."
        fi
    fi
}

build_release_pr_body() {
    local repo_root="$1"
    local script_dir="$2"
    local version="$3"
    local bt
    bt="$(printf '\x60')"
    local fence="${bt}${bt}${bt}"

    local gate_summary=""
    gate_summary="$("${script_dir}/gatekeeper-main.sh" --summary 2> /dev/null || true)"
    local notes=""
    notes="$(extract_release_notes_from_changelog "${repo_root}/CHANGELOG.md" "${version}")"

    cat << EOF
## Release Promotion: ${bt}develop${bt} -> ${bt}main${bt} (v${version})

### Release Notes (from ${bt}CHANGELOG.md${bt})
${notes}

### Main Branch Gatekeeper Status
${fence}
${gate_summary}
${fence}

### Release Promotion Checklist (${bt}-> main${bt})
- [x] **Unified Quality Gate**: ${bt}dev-workflow.sh check${bt} passed.
- [x] **Ubuntu 24.04 & 26.04 Docker Matrix**: ${bt}run-docker-matrix.sh --profiles all --record${bt} passed (8/8).
- [x] **Ubuntu 24.04 & 26.04 VMware E2E**: Sequential ${bt}real_host_e2e${bt} (4 profiles, reboot + live) verified (8/8).
- [x] **SemVer & Changelog**: ${bt}VERSION${bt} (${bt}${version}${bt}) and ${bt}CHANGELOG.md${bt} updated via ${bt}release-version.sh --bump${bt}.
- [x] **Gatekeeper Clearance**: ${bt}gatekeeper-main.sh --branch main${bt} returned PASS.
- [ ] **Human Review & Merge Commit**: Merge via **Merge Commit** (do not squash/rebase ${bt}develop -> main${bt}), then tag ${bt}v${version}${bt} on ${bt}main${bt}.
EOF
}

execute_pr_develop_flow() {
    local repo_root="$1"
    local dry_run="$2"
    local auto_squash="$3"
    local check_fn="$4"

    local current_branch=""
    current_branch="$(git -C "${repo_root}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"

    if [[ "${dry_run}" == true ]]; then
        echo "[DRY-RUN] Verify current branch ('${current_branch}') is not 'main' or 'develop' and working tree is clean"
        echo "[DRY-RUN] timeout 15s git -C '${repo_root}' fetch origin --prune"
        echo "[DRY-RUN] git -C '${repo_root}' rebase origin/develop"
        echo "[DRY-RUN] dev-workflow.sh check"
        echo "[DRY-RUN] timeout 20s git -C '${repo_root}' push -u --force-with-lease origin '${current_branch}'"
        echo "[DRY-RUN] gh pr create --base develop --head '${current_branch}' --title '<last-commit-or-branch>'"
        if [[ "${auto_squash}" == true ]]; then
            echo "[DRY-RUN] gh pr merge --auto --squash <pr-url>"
        fi
        return 0
    fi

    if [[ -z "${current_branch}" || "${current_branch}" == "main" || "${current_branch}" == "develop" || "${current_branch}" == "HEAD" ]]; then
        log_fatal "pr-develop must run on a feature/worktree branch (current: '${current_branch}')."
    fi
    if [[ -n "$(git -C "${repo_root}" status --porcelain)" ]]; then
        log_fatal "Working tree is dirty. Commit or stash changes before opening PR to develop."
    fi
    resolve_gh_config_dir "${repo_root}"
    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required for pr-develop."
    fi

    log_info "Syncing and rebasing '${current_branch}' onto origin/develop..."
    timeout 15s git -C "${repo_root}" fetch origin --prune
    git -C "${repo_root}" rebase origin/develop

    "${check_fn}"

    log_info "Pushing '${current_branch}' to origin..."
    timeout 20s git -C "${repo_root}" push -u --force-with-lease origin "${current_branch}"

    local pr_title=""
    pr_title="$(git -C "${repo_root}" log -1 --pretty=%s)"
    local pr_body=""
    pr_body="$(build_develop_pr_body "${current_branch}")"

    local existing_url=""
    existing_url="$(timeout 15s gh pr list --head "${current_branch}" --base develop --state open --json url --jq '.[0].url' 2> /dev/null || true)"

    local pr_url="${existing_url}"
    if [[ -n "${existing_url}" ]]; then
        log_info "Updating existing PR -> develop: ${existing_url}"
        update_github_pr "${existing_url}" "${pr_body}"
    else
        log_info "Opening PR '${current_branch}' -> 'develop'..."
        pr_url="$(timeout 15s gh pr create --base develop --head "${current_branch}" --title "${pr_title}" --body "${pr_body}")"
    fi
    log_success "PR -> develop ready: ${pr_url}"

    if [[ "${auto_squash}" == true && -n "${pr_url}" ]]; then
        log_info "Enabling auto-merge (Squash & Merge) on ${pr_url}..."
        timeout 15s gh pr merge --auto --squash "${pr_url}"
    fi
}

execute_release_pr_flow() {
    local repo_root="$1"
    local script_dir="$2"
    local dry_run="$3"
    local bump_type="$4"
    local vmware_mode="$5"
    local reuse_valid_matrix="$6"
    local check_fn="$7"

    if [[ "${dry_run}" == true ]]; then
        echo "[DRY-RUN] Verify clean working tree on 'develop' and fast-forward from origin/develop"
        echo "[DRY-RUN] Compute next SemVer via ${script_dir}/release-version.sh --print-next ${bump_type}"
        echo "[DRY-RUN] Verify 'chore/release-v<NEW_VER>' does not exist locally or on origin (fail-closed)"
        echo "[DRY-RUN] dev-workflow.sh check"
        echo "[DRY-RUN] ${script_dir}/run-docker-matrix.sh --profiles all --record"
        if [[ "${reuse_valid_matrix}" == true ]]; then
            echo "[DRY-RUN] Check if 8/8 (2 OS x 4 profiles, reboot+live) VMware PASS matches active code_tree_hash; otherwise ${script_dir}/run-vmware-matrix.sh ${vmware_mode} --profiles all --verify-reboot --verify-live"
        else
            echo "[DRY-RUN] ${script_dir}/run-vmware-matrix.sh ${vmware_mode} --profiles all --verify-reboot --verify-live"
        fi
        echo "[DRY-RUN] Verify detached GPG signature .agents/knowledge/os-matrix-state.json.asc (if missing/stale, prompt operator to run sign-matrix-state.sh and exit ${EXIT_CODE_GATE_BLOCKED})"
        echo "[DRY-RUN] ${script_dir}/gatekeeper-main.sh --branch main"
        echo "[DRY-RUN] git -C '${repo_root}' checkout -b 'chore/release-v<NEW_VER>' origin/develop"
        echo "[DRY-RUN] Commit updated .agents/knowledge/os-matrix-state.json and .agents/knowledge/os-matrix-state.json.asc on 'chore/release-v<NEW_VER>' (if modified)"
        echo "[DRY-RUN] ${script_dir}/release-version.sh --bump ${bump_type} (on 'chore/release-v<NEW_VER>')"
        echo "[DRY-RUN] ${script_dir}/gatekeeper-main.sh --branch main --commit HEAD"
        echo "[DRY-RUN] timeout 20s git -C '${repo_root}' push -u origin 'chore/release-v<NEW_VER>'"
        echo "[DRY-RUN] gh pr create --base develop --head 'chore/release-v<NEW_VER>' --title 'chore(release): prepare v<NEW_VER>'"
        echo "[DRY-RUN] Next step after Squash & Merge into 'develop': run 'make promote-main' (dev-workflow.sh promote-main)"
        return 0
    fi

    local current_branch=""
    current_branch="$(git -C "${repo_root}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
    if [[ "${current_branch}" != "develop" ]]; then
        log_fatal "release-pr must be executed from branch 'develop' (current: '${current_branch}')."
    fi
    local status_tmp="" status_rc=0
    status_tmp="$(mktemp)"
    git -C "${repo_root}" status --porcelain=v1 -z > "${status_tmp}" || status_rc=$?
    if [[ "${status_rc}" -ne 0 ]]; then
        rm -f "${status_tmp}"
        log_fatal "Failed to inspect git working tree status on 'develop' (exit=${status_rc})."
    fi
    local status_entry="" status_xy="" status_path="" old_path="" dirty_error=""
    while IFS= read -r -d '' status_entry; do
        [[ -z "${status_entry}" ]] && continue
        status_xy="${status_entry:0:2}"
        status_path="${status_entry:3}"
        if [[ "${status_xy:0:1}" == "R" || "${status_xy:0:1}" == "C" || "${status_xy:1:1}" == "R" || "${status_xy:1:1}" == "C" ]]; then
            # Consume the extra NUL-delimited source path emitted by porcelain -z
            IFS= read -r -d '' old_path || true
            dirty_error="Working tree on 'develop' is dirty (rename/copy '${old_path}' -> '${status_path}'). Commit or clean changes before preparing release PR."
            break
        fi
        if [[ "${reuse_valid_matrix}" == true ]] \
            && [[ "${status_path}" == ".agents/knowledge/os-matrix-state.json" || "${status_path}" == ".agents/knowledge/os-matrix-state.json.asc" ]]; then
            continue
        fi
        dirty_error="Working tree on 'develop' is dirty ('${status_path}'). Commit or clean changes before preparing release PR."
        break
    done < "${status_tmp}"
    rm -f "${status_tmp}"
    if [[ -n "${dirty_error}" ]]; then
        log_fatal "${dirty_error}"
    fi
    resolve_gh_config_dir "${repo_root}"
    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required for release-pr."
    fi

    log_info "Fast-forwarding 'develop' from origin/develop..."
    timeout 15s git -C "${repo_root}" fetch origin --prune
    git -C "${repo_root}" merge --ff-only origin/develop

    local new_ver=""
    new_ver="$("${script_dir}/release-version.sh" --print-next "${bump_type}")"
    if [[ ! "${new_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        log_fatal "Computed invalid next SemVer '${new_ver}' for bump '${bump_type}'."
    fi
    local release_branch="chore/release-v${new_ver}"

    log_info "Checking for branch collisions on '${release_branch}' (fail-closed)..."
    assert_release_branch_absent "${repo_root}" "${release_branch}"

    "${check_fn}"

    # shellcheck source=.agents/scripts/lib/os_matrix_def.sh
    source "${script_dir}/lib/os_matrix_def.sh"
    local matrix_state_file matrix_sig_file matrix_manifest_file
    matrix_state_file="${MATRIX_STATE_FILE:-${repo_root}/.agents/knowledge/os-matrix-state.json}"
    matrix_sig_file="${MATRIX_ATTESTATION_SIG:-${matrix_state_file}.asc}"
    matrix_manifest_file="${MATRIX_PROFILES_MANIFEST:-${repo_root}/.agents/knowledge/matrix-profiles.json}"

    local matrix_already_signed=false
    if [[ "${reuse_valid_matrix}" == true ]] \
        && MATRIX_STATE_FILE="${matrix_state_file}" MATRIX_PROFILES_MANIFEST="${matrix_manifest_file}" \
            verify_all_targets_passed "working-tree" "${matrix_manifest_file}" > /dev/null 2>&1 \
        && verify_matrix_state_signature "${matrix_state_file}" "${matrix_sig_file}" "${MATRIX_ATTESTOR_PUBKEY:-}" > /dev/null 2>&1; then
        matrix_already_signed=true
        log_info "Reusing valid signed 8/8 Docker + VMware matrix state (preserving os-matrix-state.json.asc)."
    else
        log_info "Running Ubuntu 24.04 & 26.04 x 4-profile Docker matrix (--profiles all --record)..."
        "${script_dir}/run-docker-matrix.sh" --profiles all --record

        if [[ "${reuse_valid_matrix}" == true ]] && has_valid_vmware_pass "${repo_root}"; then
            log_info "Reusing valid 8/8 VMware real_host_e2e PASS (reboot + live) for active code_tree_hash."
        else
            log_info "Running sequential Ubuntu 24.04 & 26.04 x 4-profile VMware matrix (${vmware_mode} --profiles all --verify-reboot --verify-live)..."
            "${script_dir}/run-vmware-matrix.sh" "${vmware_mode}" --profiles all --verify-reboot --verify-live
        fi
    fi

    if [[ "${matrix_already_signed}" != true ]] \
        && ! verify_matrix_state_signature "${matrix_state_file}" "${matrix_sig_file}" "${MATRIX_ATTESTOR_PUBKEY:-}"; then
        log_error "Matrix state attestation signature is missing or stale (operator action required)."
        log_error "Run the following operator-only commands, then re-run release-pr:"
        log_error "  MATRIX_SIGNING_KEY=\"${EXPECTED_MATRIX_ATTESTOR_SUB_FPR}!\" .agents/scripts/sign-matrix-state.sh"
        log_error "  .agents/scripts/dev-workflow.sh release-pr --bump ${bump_type} --reuse-valid-matrix"
        exit "${EXIT_CODE_GATE_BLOCKED}"
    fi

    log_info "Verifying Main Branch Gatekeeper pre-bump..."
    "${script_dir}/gatekeeper-main.sh" --branch main

    log_info "Creating release-prep branch '${release_branch}' from origin/develop (leaving local 'develop' untouched)..."
    git -C "${repo_root}" checkout -b "${release_branch}" origin/develop

    # shellcheck disable=SC2317,SC2329
    report_release_branch_failure() {
        local rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            log_error "release-pr failed after creating branch '${release_branch}'. Local 'develop' remains untouched at origin/develop. Inspect or delete '${release_branch}' before retrying."
        fi
    }
    trap report_release_branch_failure EXIT

    if [[ -n "$(git -C "${repo_root}" status --porcelain -- ".agents/knowledge/os-matrix-state.json" ".agents/knowledge/os-matrix-state.json.asc")" ]]; then
        local matrix_hash=""
        matrix_hash="$(
            python3 - "${repo_root}/.agents/knowledge/os-matrix-state.json" << 'PYEOF' 2> /dev/null || echo "current"
import json
import sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("code_tree_hash", "")[:8])
PYEOF
        )"
        git -C "${repo_root}" add \
            "${repo_root}/.agents/knowledge/os-matrix-state.json" \
            "${repo_root}/.agents/knowledge/os-matrix-state.json.asc"
        git -C "${repo_root}" commit -m "chore(matrix): record Ubuntu 24.04 & 26.04 matrix state for ${matrix_hash}"
    fi

    log_info "Bumping SemVer (${bump_type}) on '${release_branch}' (without tag)..."
    "${script_dir}/release-version.sh" --bump "${bump_type}"

    log_info "Re-verifying Main Branch Gatekeeper post-bump..."
    "${script_dir}/gatekeeper-main.sh" --branch main --commit HEAD

    log_info "Pushing '${release_branch}' to origin (no force)..."
    timeout 20s git -C "${repo_root}" push -u origin "${release_branch}"

    local pr_title="chore(release): prepare v${new_ver}"
    local pr_body=""
    pr_body="$(build_release_prep_pr_body "${repo_root}" "${script_dir}" "${new_ver}" "${release_branch}")"

    log_info "Opening release-prep PR '${release_branch}' -> 'develop'..."
    local pr_url=""
    pr_url="$(timeout 15s gh pr create --base develop --head "${release_branch}" --title "${pr_title}" --body "${pr_body}")"
    trap - EXIT
    log_success "Release-prep PR created: ${pr_url}"
    log_info "Next step: after CI passes and the PR is Squash & Merged into 'develop', run 'make promote-main' (dev-workflow.sh promote-main) to open the Release PR 'develop -> main'."
}

execute_promote_main_flow() {
    local repo_root="$1"
    local script_dir="$2"
    local dry_run="$3"

    if [[ "${dry_run}" == true ]]; then
        echo "[DRY-RUN] Verify clean working tree on 'develop'"
        echo "[DRY-RUN] timeout 15s git -C '${repo_root}' fetch origin --prune"
        echo "[DRY-RUN] git -C '${repo_root}' merge --ff-only origin/develop"
        echo "[DRY-RUN] Validate active SemVer in '${repo_root}/VERSION'"
        echo "[DRY-RUN] Verify CHANGELOG.md contains release notes heading for <ACTIVE_VER>"
        echo "[DRY-RUN] ${script_dir}/gatekeeper-main.sh --branch main --commit HEAD"
        echo "[DRY-RUN] gh pr create --base main --head develop --title 'chore(release): promote v<ACTIVE_VER> to main' (or update existing open PR; stop at PR creation)"
        return 0
    fi

    local current_branch=""
    current_branch="$(git -C "${repo_root}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
    if [[ "${current_branch}" != "develop" ]]; then
        log_fatal "promote-main must be executed from branch 'develop' (current: '${current_branch}')."
    fi
    if [[ -n "$(git -C "${repo_root}" status --porcelain)" ]]; then
        log_fatal "Working tree on 'develop' is dirty. Commit or clean changes before promoting to 'main'."
    fi
    resolve_gh_config_dir "${repo_root}"
    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required for promote-main."
    fi

    log_info "Fast-forwarding 'develop' from origin/develop..."
    timeout 15s git -C "${repo_root}" fetch origin --prune
    git -C "${repo_root}" merge --ff-only origin/develop

    local active_ver=""
    if [[ ! -f "${repo_root}/VERSION" ]]; then
        log_fatal "Missing VERSION file at '${repo_root}/VERSION'."
    fi
    active_ver="$(tr -d '[:space:]' < "${repo_root}/VERSION")"
    if [[ ! "${active_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        log_fatal "Invalid SemVer in VERSION: '${active_ver}'."
    fi

    log_info "Validating CHANGELOG.md entry for v${active_ver}..."
    extract_release_notes_from_changelog "${repo_root}/CHANGELOG.md" "${active_ver}" > /dev/null

    log_info "Verifying Main Branch Gatekeeper for HEAD (no VM/Docker rebuilds)..."
    "${script_dir}/gatekeeper-main.sh" --branch main --commit HEAD || log_fatal "Main Branch Gatekeeper failed; refusing to promote 'develop' to 'main'."

    local pr_title="chore(release): promote v${active_ver} to main"
    local pr_body=""
    pr_body="$(build_release_pr_body "${repo_root}" "${script_dir}" "${active_ver}")"

    local existing_url=""
    existing_url="$(timeout 15s gh pr list --head develop --base main --state open --json url --jq '.[0].url' 2> /dev/null || true)"

    if [[ -n "${existing_url}" ]]; then
        log_info "Updating existing Release PR develop -> main: ${existing_url}"
        update_github_pr "${existing_url}" "${pr_body}" "${pr_title}"
        log_success "Release PR updated (awaiting human Merge Commit): ${existing_url}"
    else
        log_info "Opening Release PR develop -> main..."
        local pr_url=""
        pr_url="$(timeout 15s gh pr create --base main --head develop --title "${pr_title}" --body "${pr_body}")"
        log_success "Release PR created (awaiting human Merge Commit): ${pr_url}"
    fi
    log_info "Next step: review and Merge Commit into 'main', then create & push signed tag 'v${active_ver}' on 'main'."
}
