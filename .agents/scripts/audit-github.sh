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
    ".gitleaks.toml"
    ".yamllint.yml"
    ".pre-commit-config.yaml"
    "VERSION"
    "CHANGELOG.md"
    ".github/CODEOWNERS"
    ".github/dependabot.yml"
    ".github/workflows/ci.yml"
    ".github/workflows/codeql.yml"
    ".github/workflows/release.yml"
    ".github/workflows/staging-verify.yml"
    ".github/workflows/upstream-pins-check.yml"
    ".github/actions/build-and-scan-sbom/action.yml"
    ".github/release-gpg-pubkey.asc"
    ".github/matrix-attestor-pubkey.asc"
    ".github/ISSUE_TEMPLATE/bug_report.yml"
    ".github/ISSUE_TEMPLATE/feature_request.yml"
    ".github/PULL_REQUEST_TEMPLATE.md"
    "governance/apply-governance.sh"
    "governance/ruleset-main.json"
    "governance/ruleset-develop.json"
    "governance/ruleset-tags.json"
    "governance/environment-release.json"
    "governance/environment-staging.json"
    "governance/deployment-policy-release-tags.json"
    "docs/adr/README.md"
)

for rel_path in "${REQUIRED_FILES[@]}"; do
    full_path="${REPO_ROOT}/${rel_path}"
    if [[ ! -s "${full_path}" ]]; then
        log_warn "Missing or empty required GitHub repository standard file: ${rel_path}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# Content checks (P2-6)
if [[ -f "${REPO_ROOT}/SECURITY.md" ]]; then
    if ! grep -qiE "security/advisories|Private Vulnerability Reporting|@" "${REPO_ROOT}/SECURITY.md"; then
        log_warn "SECURITY.md lacks a concrete vulnerability disclosure channel."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ -f "${REPO_ROOT}/.github/CODEOWNERS" ]]; then
    if ! grep -qE "@[A-Za-z0-9_-]+" "${REPO_ROOT}/.github/CODEOWNERS"; then
        log_warn ".github/CODEOWNERS does not define any owner handle."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ -f "${REPO_ROOT}/.github/dependabot.yml" ]]; then
    if ! grep -q "package-ecosystem:" "${REPO_ROOT}/.github/dependabot.yml"; then
        log_warn ".github/dependabot.yml lacks package-ecosystem definitions."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ -f "${REPO_ROOT}/.gitleaks.toml" ]]; then
    if grep -qE '\^id_\.\*' "${REPO_ROOT}/.gitleaks.toml"; then
        log_warn ".gitleaks.toml contains overly broad '^id_.*' allowlist that hides root private keys."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ -d "${REPO_ROOT}/docs/adr" ]]; then
    adr_count=0
    adr_count="$(find "${REPO_ROOT}/docs/adr" -maxdepth 1 -name '[0-9][0-9][0-9][0-9]-*.md' | wc -l | tr -d '[:space:]')"
    if [[ "${adr_count}" -lt 1 ]]; then
        log_warn "docs/adr/ contains no numbered Architecture Decision Records."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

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
