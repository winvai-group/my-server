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
import json, os, subprocess, sys
repo = sys.argv[1]
state_path = os.path.join(repo, ".agents/knowledge/os-matrix-state.json")
if not os.path.isfile(state_path):
    sys.exit(1)
res = subprocess.run(
    ["bash", "-c", 'source "$1/.agents/scripts/lib/os_matrix_def.sh" && compute_code_tree_hash "$1"', "_", repo],
    capture_output=True, text=True
)
if res.returncode != 0:
    sys.exit(1)
active_hash = res.stdout.strip()
with open(state_path, "r", encoding="utf-8") as f:
    data = json.load(f)
targets = data.get("targets", {})
for t in ("ubuntu-24.04", "ubuntu-26.04"):
    r = targets.get(t, {}).get("real_host_e2e", {})
    if r.get("status") != "PASS" or r.get("code_tree_hash") != active_hash:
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
import re, sys
cl_path, ver = sys.argv[1:3]
with open(cl_path, "r", encoding="utf-8") as f:
    content = f.read()
m = re.search(rf"##\s+\[?v?{re.escape(ver)}\]?[^\n]*\n(.*?)(?=\n##\s+|\Z)", content, re.DOTALL)
if not m:
    sys.stderr.write(f"ERROR: No release notes entry found for version {ver} in {cl_path}\n")
    sys.exit(1)
print(m.group(1).strip())
PYEOF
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
- [x] **Ubuntu 24.04 & 26.04 Docker Matrix**: ${bt}run-docker-matrix.sh --record${bt} passed (2/2).
- [x] **Ubuntu 24.04 & 26.04 VMware E2E**: Sequential ${bt}real_host_e2e${bt} verified (2/2).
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
        echo "[DRY-RUN] dev-workflow.sh check"
        echo "[DRY-RUN] ${script_dir}/run-docker-matrix.sh --record"
        if [[ "${reuse_valid_matrix}" == true ]]; then
            echo "[DRY-RUN] Check if 2/2 VMware PASS matches active code_tree_hash; otherwise ${script_dir}/run-vmware-matrix.sh ${vmware_mode} --verify-reboot --verify-live"
        else
            echo "[DRY-RUN] ${script_dir}/run-vmware-matrix.sh ${vmware_mode} --verify-reboot --verify-live"
        fi
        echo "[DRY-RUN] ${script_dir}/gatekeeper-main.sh --branch main"
        echo "[DRY-RUN] Commit updated .agents/knowledge/os-matrix-state.json (if modified)"
        echo "[DRY-RUN] ${script_dir}/release-version.sh --bump ${bump_type}"
        echo "[DRY-RUN] ${script_dir}/gatekeeper-main.sh --branch main"
        echo "[DRY-RUN] timeout 20s git -C '${repo_root}' push origin develop"
        echo "[DRY-RUN] gh pr create --base main --head develop --title 'chore(release): promote v<NEW_VER> to main' (stop at PR creation)"
        return 0
    fi

    local current_branch=""
    current_branch="$(git -C "${repo_root}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
    if [[ "${current_branch}" != "develop" ]]; then
        log_fatal "release-pr must be executed from branch 'develop' (current: '${current_branch}')."
    fi
    if [[ -n "$(git -C "${repo_root}" status --porcelain)" ]]; then
        log_fatal "Working tree on 'develop' is dirty. Commit or clean changes before preparing release PR."
    fi
    resolve_gh_config_dir "${repo_root}"
    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required for release-pr."
    fi

    log_info "Fast-forwarding 'develop' from origin/develop..."
    timeout 15s git -C "${repo_root}" fetch origin --prune
    git -C "${repo_root}" merge --ff-only origin/develop

    "${check_fn}"

    log_info "Running Ubuntu 24.04 & 26.04 Docker matrix (--record)..."
    "${script_dir}/run-docker-matrix.sh" --record

    if [[ "${reuse_valid_matrix}" == true ]] && has_valid_vmware_pass "${repo_root}"; then
        log_info "Reusing valid 2/2 VMware real_host_e2e PASS for active code_tree_hash."
    else
        log_info "Running sequential Ubuntu 24.04 & 26.04 VMware matrix (${vmware_mode} --verify-reboot --verify-live)..."
        "${script_dir}/run-vmware-matrix.sh" "${vmware_mode}" --verify-reboot --verify-live
    fi

    log_info "Verifying Main Branch Gatekeeper pre-bump..."
    "${script_dir}/gatekeeper-main.sh" --branch main

    if [[ -n "$(git -C "${repo_root}" status --porcelain -- ".agents/knowledge/os-matrix-state.json")" ]]; then
        local matrix_hash=""
        matrix_hash="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("code_tree_hash", "")[:8])' "${repo_root}/.agents/knowledge/os-matrix-state.json" 2> /dev/null || echo "current")"
        git -C "${repo_root}" add "${repo_root}/.agents/knowledge/os-matrix-state.json"
        git -C "${repo_root}" commit -m "chore(matrix): record Ubuntu 24.04 & 26.04 matrix state for ${matrix_hash}"
    fi

    log_info "Bumping SemVer (${bump_type}) on 'develop' (without tag)..."
    "${script_dir}/release-version.sh" --bump "${bump_type}"

    log_info "Re-verifying Main Branch Gatekeeper post-bump..."
    "${script_dir}/gatekeeper-main.sh" --branch main

    local new_ver=""
    new_ver="$(tr -d '[:space:]' < "${repo_root}/VERSION")"

    log_info "Pushing 'develop' to origin..."
    timeout 20s git -C "${repo_root}" push origin develop

    local pr_title="chore(release): promote v${new_ver} to main"
    local pr_body=""
    pr_body="$(build_release_pr_body "${repo_root}" "${script_dir}" "${new_ver}")"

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
}
