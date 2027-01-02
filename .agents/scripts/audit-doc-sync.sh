#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-doc-sync.sh
# Purpose: Verify documentation (README.md, README_RU.md) is fully synchronized
#          with codebase CLI flags, configuration parameters, localization,
#          and OS matrix.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
DOC_EN="${REPO_ROOT}/README.md"
DOC_RU="${REPO_ROOT}/README_RU.md"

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

# 2. Check CLI options consistency dynamically from setup.sh & deploy.sh
CLI_FLAGS=()
mapfile -t CLI_FLAGS < <(
    python3 - "${REPO_ROOT}/setup.sh" "${REPO_ROOT}/deploy.sh" << 'PYEOF'
import re
import sys

flags = set()
for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"parse_arguments\(\)\s*\{.*?\n\}", text, re.DOTALL)
    block = m.group(0) if m else text
    for flag in re.findall(r"(--[a-z][a-z0-9-]*)", block):
        flags.add(flag)
for flag in sorted(flags):
    print(flag)
PYEOF
)
if [[ "${#CLI_FLAGS[@]}" -eq 0 ]]; then
    log_fatal "Failed to dynamically extract CLI flags from setup.sh/deploy.sh (fail-closed)."
fi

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

# 3. Check Target OS coverage in documentation
REQUIRED_DISTRO_NAMES=("Ubuntu" "24.04" "26.04")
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

# 4. Check Key Configuration Variables & Russian Localization via sync-docs.sh
if [[ -x "${SCRIPT_DIR}/sync-docs.sh" ]]; then
    if ! "${SCRIPT_DIR}/sync-docs.sh" --check; then
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

# 5. Regression check: forbid stale 2/2 matrix wording in active templates, scripts, and docs (WP-9)
STALE_MATRIX_HITS=""
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
    grep_rc=0
    STALE_MATRIX_HITS="$(
        git -C "${REPO_ROOT}" grep --untracked -nE '2/2 (docker_smoke|real_host_e2e|VMware)' -- \
            .github/ .agents/scripts/ .agents/rules/ .agents/skills/ .agents/knowledge/ \
            AGENTS.md GEMINI.md CONTRIBUTING.md docs/ governance/README.md README.md README_RU.md \
            ':(exclude).agents/scripts/audit-doc-sync.sh' \
            ':(exclude)CHANGELOG.md'
    )" || grep_rc=$?
    if [[ "${grep_rc}" -gt 1 ]]; then
        log_fatal "git grep failed while scanning for stale '2/2' matrix wording (exit ${grep_rc}; fail-closed)."
    fi
else
    STALE_MATRIX_HITS="$(
        grep -rnE '2/2 (docker_smoke|real_host_e2e|VMware)' \
            "${REPO_ROOT}/.github" "${REPO_ROOT}/.agents/scripts" \
            "${REPO_ROOT}/.agents/rules" "${REPO_ROOT}/.agents/skills" "${REPO_ROOT}/.agents/knowledge" \
            "${REPO_ROOT}/AGENTS.md" "${REPO_ROOT}/GEMINI.md" \
            "${REPO_ROOT}/CONTRIBUTING.md" "${REPO_ROOT}/docs" "${REPO_ROOT}/governance/README.md" \
            "${REPO_ROOT}/README.md" "${REPO_ROOT}/README_RU.md" \
            --exclude='audit-doc-sync.sh' 2> /dev/null || true
    )"
fi
if [[ -n "${STALE_MATRIX_HITS}" ]]; then
    log_warn "Stale '2/2' matrix wording detected (expected '8/8' for 2 OS x 4 profiles):"
    while IFS= read -r hit; do
        [[ -n "${hit}" ]] && log_warn "  ${hit}"
        VIOLATIONS=$((VIOLATIONS + 1))
    done <<< "${STALE_MATRIX_HITS}"
fi

# 6. Git Pre-Commit Sync Invariant Check (fail-closed if git diff fails)
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
    code_changes=""
    doc_changes=""
    if ! code_changes="$(git -C "${REPO_ROOT}" diff --cached --name-only -- 'lib/*.sh' 'deploy.sh' 'setup.sh' 'templates/*' 'config/server.conf.example' '.agents/scripts/*.sh')"; then
        log_fatal "git diff --cached failed while auditing code changes (fail-closed)."
    fi
    if ! doc_changes="$(git -C "${REPO_ROOT}" diff --cached --name-only -- 'README.md' 'README_RU.md')"; then
        log_fatal "git diff --cached failed while auditing doc changes (fail-closed)."
    fi

    if [[ -n "${code_changes}" && -z "${doc_changes}" ]]; then
        unstaged_docs=""
        if ! unstaged_docs="$(git -C "${REPO_ROOT}" diff --name-only -- 'README.md' 'README_RU.md')"; then
            log_fatal "git diff failed while checking unstaged docs (fail-closed)."
        fi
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
