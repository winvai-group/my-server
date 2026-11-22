#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-github.sh
# Purpose: Audit repository readiness for publication on GitHub
#          (workflows, templates, licenses, community standards, git hygiene).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
VIOLATIONS=0

log_info "Auditing repository for GitHub publication readiness..."

REQUIRED_FILES=(
    "LICENSE"
    "SECURITY.md"
    "CONTRIBUTING.md"
    ".editorconfig"
    ".gitattributes"
    ".gitignore"
    "VERSION"
    "CHANGELOG.md"
    ".github/workflows/ci.yml"
    ".github/workflows/release.yml"
    ".github/ISSUE_TEMPLATE/bug_report.yml"
    ".github/ISSUE_TEMPLATE/feature_request.yml"
    ".github/PULL_REQUEST_TEMPLATE.md"
)

for rel_path in "${REQUIRED_FILES[@]}"; do
    full_path="${REPO_ROOT}/${rel_path}"
    if [[ ! -f "${full_path}" ]]; then
        log_warn "Missing required GitHub repository standard file: ${rel_path}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# Check .gitignore rules
if [[ -f "${REPO_ROOT}/.gitignore" ]]; then
    if ! grep -qE "(config/server\.conf|\*\.conf\b)" "${REPO_ROOT}/.gitignore"; then
        log_warn ".gitignore does not protect server.conf from accidental commit!"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

# Check .gitattributes line endings
if [[ -f "${REPO_ROOT}/.gitattributes" ]]; then
    if ! grep -q "eol=lf" "${REPO_ROOT}/.gitattributes"; then
        log_warn ".gitattributes does not enforce eol=lf for shell scripts!"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ "${VIOLATIONS}" -eq 0 ]]; then
    log_success "GitHub readiness audit PASSED! Repository adheres to GitHub production standards."
    exit "${EXIT_CODE_SUCCESS}"
else
    log_error "GitHub readiness audit failed with ${VIOLATIONS} missing item(s)."
    exit "${EXIT_CODE_ERROR}"
fi
