#!/bin/bash
# ==============================================================================
# .agents/scripts/configure-branch-protection.sh
# Purpose: [DEPRECATED] Legacy classic branch protection API helper.
#          Use governance/apply-governance.sh (GitHub Repository Rulesets) instead.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"
TARGET_BRANCH="all"
REPO_SLUG=""
DRY_RUN=false
ALLOW_FREE_PLAN=false
SOLO_MAINTAINER=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -r, --repo <owner/repo>     Target GitHub repository slug (auto-detected from origin by default)
  -b, --branch <name|all>     Target branch: 'main', 'develop', or 'all' (default: all)
  -n, --dry-run               Print API requests and payload payloads without applying
      --solo-maintainer       Solo-maintainer exception: keep enforce_admins=true, strict CI checks,
                              no force-push/deletions, and PR requirement, but set required approvals
                              to 0 and require_code_owner_reviews=false (avoids self-lock when only 1
                              collaborator exists). Remove this flag once a second reviewer joins.
      --allow-free-plan       Warn and exit 0 if GitHub returns HTTP 403 due to GitHub Free plan limits
  -h, --help                  Show this help message

Examples:
  $0 --dry-run
  $0 --repo my-org/linux-hardening-setup --branch main
  $0 --repo my-org/linux-hardening-setup --solo-maintainer
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -r | --repo)
            REPO_SLUG="$2"
            shift 2
            ;;
        -b | --branch)
            TARGET_BRANCH="$2"
            shift 2
            ;;
        -n | --dry-run)
            DRY_RUN=true
            shift 1
            ;;
        --solo-maintainer)
            SOLO_MAINTAINER=true
            shift 1
            ;;
        --allow-free-plan)
            ALLOW_FREE_PLAN=true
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

# Detect repo slug from origin if not provided (fail-closed)
if [[ -z "${REPO_SLUG}" ]]; then
    origin_url="$(git -C "${REPO_ROOT}" config --get remote.origin.url 2> /dev/null || true)"
    if [[ -n "${origin_url}" ]]; then
        # Parse git@github.com:owner/repo.git or https://github.com/owner/repo.git
        REPO_SLUG="$(echo "${origin_url}" | sed -E 's#(.*github\.com[:/])(.*)(\.git)?$#\2#' | sed 's/\.git$//')"
    fi
    if [[ -z "${REPO_SLUG}" ]]; then
        log_fatal "Unable to determine GitHub repository slug from 'remote.origin.url' (fail-closed). Pass --repo <owner/repo> explicitly."
    fi
fi

apply_protection_payload() {
    local branch="$1"
    local endpoint="$2"
    local payload="$3"
    local api_err=""

    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required to configure remote branch protection."
    fi

    if api_err="$(echo "${payload}" | gh api -X PUT "${endpoint}" --input - 2>&1)"; then
        log_success "Branch protection applied to '${branch}' successfully."
        return 0
    fi

    if [[ "${ALLOW_FREE_PLAN}" == true ]] && grep -qE "Upgrade to GitHub Pro|HTTP 403" <<< "${api_err}"; then
        log_warn "Branch protection for '${branch}' skipped: private repository on GitHub Free plan does not support remote branch protection API."
        log_warn "Local Git hooks (.agents/hooks/git-hooks/{pre-commit,pre-push}) remain active for branch governance."
        return 0
    fi

    echo "${api_err}" >&2
    log_fatal "Failed to apply branch protection for '${branch}'."
}

configure_main_protection() {
    local endpoint="repos/${REPO_SLUG}/branches/main/protection"
    local req_approvals=1
    local req_codeowners="true"
    if [[ "${SOLO_MAINTAINER}" == true ]]; then
        log_warn "Solo-maintainer exception enabled (--solo-maintainer) for 'main': setting required_approving_review_count=0 and require_code_owner_reviews=false while keeping enforce_admins=true, strict CI checks, and PR requirement. Re-run without --solo-maintainer once a second reviewer is added."
        req_approvals=0
        req_codeowners="false"
    fi
    local payload
    payload="$(
        cat << EOF
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "Fast Lint & Security Audits",
      "Unit Tests & Coverage",
      "Security Scan (Trivy)",
      "Main Branch Gatekeeper",
      "Ubuntu LTS Matrix Smoke (ubuntu-24.04)",
      "Ubuntu LTS Matrix Smoke (ubuntu-26.04)"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": ${req_codeowners},
    "required_approving_review_count": ${req_approvals}
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_linear_history": false
}
EOF
    )"

    log_info "Configuring branch protection for 'main' on ${REPO_SLUG}..."
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh api -X PUT \"${endpoint}\" --input -"
        echo "${payload}"
        log_success "[DRY-RUN] Branch protection simulation for 'main' completed."
        return 0
    fi

    apply_protection_payload "main" "${endpoint}" "${payload}"
}

configure_develop_protection() {
    local endpoint="repos/${REPO_SLUG}/branches/develop/protection"
    local req_approvals=1
    local req_codeowners="true"
    if [[ "${SOLO_MAINTAINER}" == true ]]; then
        log_warn "Solo-maintainer exception enabled (--solo-maintainer) for 'develop': setting required_approving_review_count=0 and require_code_owner_reviews=false while keeping enforce_admins=true, strict CI checks, and PR requirement. Re-run without --solo-maintainer once a second reviewer is added."
        req_approvals=0
        req_codeowners="false"
    fi
    local payload
    payload="$(
        cat << EOF
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "Fast Lint & Security Audits",
      "Unit Tests & Coverage",
      "Security Scan (Trivy)",
      "Ubuntu LTS Matrix Smoke (ubuntu-24.04)",
      "Ubuntu LTS Matrix Smoke (ubuntu-26.04)"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": ${req_codeowners},
    "required_approving_review_count": ${req_approvals}
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_linear_history": false
}
EOF
    )"

    log_info "Configuring branch protection for 'develop' on ${REPO_SLUG}..."
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh api -X PUT \"${endpoint}\" --input -"
        echo "${payload}"
        log_success "[DRY-RUN] Branch protection simulation for 'develop' completed."
        return 0
    fi

    apply_protection_payload "develop" "${endpoint}" "${payload}"
}

if [[ "${TARGET_BRANCH}" == "main" || "${TARGET_BRANCH}" == "all" ]]; then
    log_warn "DEPRECATED: configure-branch-protection.sh targets classic branch protection. Prefer governance/apply-governance.sh (Rulesets)."
    configure_main_protection
fi

if [[ "${TARGET_BRANCH}" == "develop" || "${TARGET_BRANCH}" == "all" ]]; then
    configure_develop_protection
fi
