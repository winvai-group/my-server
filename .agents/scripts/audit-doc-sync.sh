#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-doc-sync.sh
# Purpose: Verify documentation (README.md, README_RU.md) is fully synchronized
#          with codebase CLI flags, configuration parameters, and OS matrix.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
DOC_EN="${REPO_ROOT}/README.md"
DOC_RU="${REPO_ROOT}/README_RU.md"
CONF_EXAMPLE="${REPO_ROOT}/config/server.conf.example"

VIOLATIONS=0

log_info "Auditing documentation synchronization across repository..."

# 1. Verify existence of primary documentation files
if [[ ! -f "${DOC_EN}" ]]; then
    log_error "English documentation README.md is missing!"
    VIOLATIONS=$((VIOLATIONS + 1))
fi

if [[ ! -f "${DOC_RU}" ]]; then
    log_error "Russian documentation README_RU.md is missing!"
    VIOLATIONS=$((VIOLATIONS + 1))
fi

# 2. Check CLI options consistency
CLI_FLAGS=("--config" "--dry-run" "--rollback" "--help")
for flag in "${CLI_FLAGS[@]}"; do
    if ! grep -q -- "${flag}" "${DOC_EN}"; then
        log_warn "README.md is missing documentation for CLI flag: ${flag}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
    if ! grep -q -- "${flag}" "${DOC_RU}"; then
        log_warn "README_RU.md is missing documentation for CLI flag: ${flag}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# Check --local flag in deploy.sh
if grep -q -- "--local" "${REPO_ROOT}/deploy.sh"; then
    if ! grep -q -- "--local" "${DOC_EN}"; then
        log_warn "README.md is missing documentation for deploy.sh flag: --local"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
    if ! grep -q -- "--local" "${DOC_RU}"; then
        log_warn "README_RU.md is missing documentation for deploy.sh flag: --local"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

# 3. Check Target OS coverage in documentation
REQUIRED_DISTRO_NAMES=("Ubuntu" "Debian" "AlmaLinux" "CentOS" "Fedora")
for distro in "${REQUIRED_DISTRO_NAMES[@]}"; do
    if ! grep -qi "${distro}" "${DOC_EN}"; then
        log_warn "README.md does not mention supported distribution family: ${distro}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
    if ! grep -qi "${distro}" "${DOC_RU}"; then
        log_warn "README_RU.md does not mention supported distribution family: ${distro}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# 4. Check Key Configuration Variables from server.conf.example
KEY_CONF_VARS=(
    "SERVER_IP"
    "TARGET_SSH_PORT"
    "TARGET_ADMIN_USER"
    "PRIMARY_DOMAIN"
    "NGINX_BACKEND_PORT"
    "DOH_UPSTREAM_SERVERS"
)

for var_name in "${KEY_CONF_VARS[@]}"; do
    if ! grep -q "${var_name}" "${DOC_EN}"; then
        log_warn "README.md does not document key config variable: ${var_name}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
    if ! grep -q "${var_name}" "${DOC_RU}"; then
        log_warn "README_RU.md does not document key config variable: ${var_name}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# 5. Git Pre-Commit Sync Invariant Check (if in a git repository)
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &>/dev/null; then
    # Check if code files are staged/modified while docs are untouched
    code_changes="$(git -C "${REPO_ROOT}" diff --cached --name-only -- 'lib/*.sh' 'deploy.sh' 'setup.sh' 'templates/*' || true)"
    doc_changes="$(git -C "${REPO_ROOT}" diff --cached --name-only -- 'README.md' 'README_RU.md' || true)"

    if [[ -n "${code_changes}" && -z "${doc_changes}" ]]; then
        # Check if there are unstaged doc modifications
        unstaged_docs="$(git -C "${REPO_ROOT}" diff --name-only -- 'README.md' 'README_RU.md' || true)"
        if [[ -n "${unstaged_docs}" ]]; then
            log_warn "Pre-commit check: Documentation has unstaged changes. Stage README.md and README_RU.md before committing!"
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            log_warn "Pre-commit check: Code changes are staged without corresponding documentation updates in README.md / README_RU.md."
            VIOLATIONS=$((VIOLATIONS + 1))
        fi
    fi
fi

if [[ "${VIOLATIONS}" -eq 0 ]]; then
    log_success "Documentation synchronization audit PASSED! Code and docs are fully aligned."
    exit "${EXIT_CODE_SUCCESS}"
else
    log_error "Documentation synchronization audit failed with ${VIOLATIONS} issue(s)."
    exit "${EXIT_CODE_ERROR}"
fi
