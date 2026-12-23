#!/bin/bash
# ==============================================================================
# .agents/scripts/worktree-cleanup.sh
# Purpose: Audit and safely prune merged or stale Git worktrees and ephemeral
#          agent branches while protecting 'main' and 'develop'.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"
MODE="dry-run"
FETCH_REMOTE=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Audit Git worktrees and prune those whose branches are already merged into
origin/develop or origin/main (or merged via GitHub PR).

Options:
  -n, --dry-run    Preview stale/merged worktrees without deleting (default)
  -p, --prune      Remove merged clean worktrees and delete their local branches
  -f, --fetch      Run 'git fetch origin --prune' before inspecting refs
  -h, --help       Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -n | --dry-run)
            MODE="dry-run"
            shift 1
            ;;
        -p | --prune)
            MODE="prune"
            shift 1
            ;;
        -f | --fetch)
            FETCH_REMOTE=true
            shift 1
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

if [[ "${FETCH_REMOTE}" == true ]]; then
    log_info "Fetching and pruning origin refs..."
    timeout 15s git -C "${REPO_ROOT}" fetch origin --prune
fi

resolve_target_ref() {
    local candidate
    for candidate in "$1" "$2"; do
        if git -C "${REPO_ROOT}" rev-parse --verify "${candidate}" > /dev/null 2>&1; then
            echo "${candidate}"
            return 0
        fi
    done
    echo ""
}

DEVELOP_REF="$(resolve_target_ref "refs/remotes/origin/develop" "refs/heads/develop")"
MAIN_REF="$(resolve_target_ref "refs/remotes/origin/main" "refs/heads/main")"

if [[ -z "${DEVELOP_REF}" && -z "${MAIN_REF}" ]]; then
    log_fatal "Could not locate develop or main refs in repository."
fi

# Collect squash-merged PR (headRefName -> headRefOid) from GitHub if gh CLI is authenticated
MERGED_PR_SHAS=""
if command -v gh > /dev/null 2>&1 && gh auth status > /dev/null 2>&1; then
    MERGED_PR_SHAS="$(timeout 10s gh pr list --state merged --limit 100 --json headRefName,headRefOid --jq '.[] | "\(.headRefName) \(.headRefOid)"' 2> /dev/null || true)"
fi

is_branch_merged() {
    local branch="$1"
    if [[ -n "${DEVELOP_REF}" ]] && git -C "${REPO_ROOT}" merge-base --is-ancestor "${branch}" "${DEVELOP_REF}" 2> /dev/null; then
        return 0
    fi
    if [[ -n "${MAIN_REF}" ]] && git -C "${REPO_ROOT}" merge-base --is-ancestor "${branch}" "${MAIN_REF}" 2> /dev/null; then
        return 0
    fi
    if [[ -n "${MERGED_PR_SHAS}" ]]; then
        local local_tip=""
        local_tip="$(git -C "${REPO_ROOT}" rev-parse --verify "refs/heads/${branch}" 2> /dev/null || true)"
        if [[ -n "${local_tip}" ]] && grep -Fxq "${branch} ${local_tip}" <<< "${MERGED_PR_SHAS}"; then
            return 0
        fi
    fi
    return 1
}

CURRENT_WT="$(cd "${REPO_ROOT}" && pwd -P)"
WORKTREE_COUNT=0
PRUNE_CANDIDATES=0
PRUNED_COUNT=0

log_info "Scanning Git worktrees (mode: ${MODE})..."

wt_path=""
wt_branch=""

process_worktree_entry() {
    local path="$1"
    local branch="$2"

    [[ -z "${path}" ]] && return 0
    WORKTREE_COUNT=$((WORKTREE_COUNT + 1))

    if [[ -z "${branch}" || "${branch}" == "main" || "${branch}" == "develop" ]]; then
        return 0
    fi

    local abs_wt=""
    if [[ -d "${path}" ]]; then
        abs_wt="$(cd "${path}" && pwd -P)"
    fi
    if [[ "${abs_wt}" == "${CURRENT_WT}" ]]; then
        log_info "Skipping active current worktree: ${path} [${branch}]"
        return 0
    fi

    if ! is_branch_merged "${branch}"; then
        log_info "Keeping unmerged worktree: ${path} [${branch}]"
        return 0
    fi

    if [[ -d "${path}" ]] && [[ -n "$(git -C "${path}" status --porcelain 2> /dev/null || true)" ]]; then
        log_warn "Merged worktree has uncommitted changes (skipping): ${path} [${branch}]"
        return 0
    fi

    PRUNE_CANDIDATES=$((PRUNE_CANDIDATES + 1))
    if [[ "${MODE}" == "dry-run" ]]; then
        echo "[DRY-RUN] Would remove merged worktree '${path}' and delete branch '${branch}'"
    else
        log_info "Removing merged worktree '${path}' [${branch}]..."
        if git -C "${REPO_ROOT}" worktree remove "${path}" 2> /dev/null; then
            git -C "${REPO_ROOT}" branch -D "${branch}" 2> /dev/null || true
            PRUNED_COUNT=$((PRUNED_COUNT + 1))
            log_success "Removed worktree and local branch '${branch}'."
        else
            log_warn "Could not remove worktree '${path}'."
        fi
    fi
}

while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ -z "${line}" ]]; then
        process_worktree_entry "${wt_path}" "${wt_branch}"
        wt_path=""
        wt_branch=""
        continue
    fi
    case "${line}" in
        "worktree "*)
            wt_path="${line#worktree }"
            ;;
        "branch refs/heads/"*)
            wt_branch="${line#branch refs/heads/}"
            ;;
    esac
done < <(
    git -C "${REPO_ROOT}" worktree list --porcelain
    echo ""
)

if [[ "${MODE}" == "prune" ]]; then
    git -C "${REPO_ROOT}" worktree prune
    log_success "Worktree cleanup finished: inspected=${WORKTREE_COUNT}, pruned=${PRUNED_COUNT}."
else
    log_info "Dry-run complete: inspected=${WORKTREE_COUNT}, prune_candidates=${PRUNE_CANDIDATES}."
fi
