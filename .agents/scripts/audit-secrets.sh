#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-secrets.sh
# Purpose: Scan codebase for leaked credentials, private keys, and secrets
#          using Gitleaks (CLI or containerized).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
MODE="full"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -s, --staged    Scan only staged git changes (suitable for pre-commit)
  -h, --help      Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s | --staged)
            MODE="staged"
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

log_info "Auditing repository for hardcoded secrets and credentials (Gitleaks, mode: ${MODE})..."

run_gitleaks_local() {
    local bin="$1"
    if [[ "${MODE}" == "staged" ]]; then
        (cd "${REPO_ROOT}" && "${bin}" git --staged --no-banner --redact)
        return $?
    fi
    local rc=0
    log_info "Running Gitleaks directory scan (working tree including untracked files)..."
    "${bin}" dir "${REPO_ROOT}" --no-banner --redact || rc=$?
    log_info "Running Gitleaks git history scan (full commit history)..."
    "${bin}" git "${REPO_ROOT}" --no-banner --redact || rc=$?
    return "${rc}"
}

if command -v gitleaks > /dev/null 2>&1; then
    log_info "Running Gitleaks via local binary..."
    if run_gitleaks_local gitleaks; then
        log_success "Gitleaks secret audit PASSED cleanly! No leaks detected."
        exit "${EXIT_CODE_SUCCESS}"
    else
        log_error "Gitleaks detected secret leaks in codebase!"
        exit "${EXIT_CODE_ERROR}"
    fi
elif [[ -x "${HOME}/.local/bin/gitleaks" ]]; then
    log_info "Running Gitleaks via ~/.local/bin/gitleaks..."
    if run_gitleaks_local "${HOME}/.local/bin/gitleaks"; then
        log_success "Gitleaks secret audit PASSED cleanly! No leaks detected."
        exit "${EXIT_CODE_SUCCESS}"
    else
        log_error "Gitleaks detected secret leaks in codebase!"
        exit "${EXIT_CODE_ERROR}"
    fi
elif command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1; then
    GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
    log_info "Running Gitleaks via Docker container (${GITLEAKS_IMAGE})..."
    if [[ "${MODE}" == "staged" ]]; then
        if docker run --rm -v "${REPO_ROOT}:/path" -w /path "${GITLEAKS_IMAGE}" git --staged --no-banner --redact; then
            log_success "Gitleaks secret audit PASSED cleanly! No leaks detected."
            exit "${EXIT_CODE_SUCCESS}"
        else
            log_error "Gitleaks detected secret leaks in codebase!"
            exit "${EXIT_CODE_ERROR}"
        fi
    else
        docker_rc=0
        log_info "Running Gitleaks directory scan via Docker..."
        docker run --rm -v "${REPO_ROOT}:/path:ro" "${GITLEAKS_IMAGE}" dir /path --no-banner --redact || docker_rc=$?
        log_info "Running Gitleaks git history scan via Docker..."
        docker run --rm -v "${REPO_ROOT}:/path:ro" -w /path "${GITLEAKS_IMAGE}" git /path --no-banner --redact || docker_rc=$?
        if [[ "${docker_rc}" -eq 0 ]]; then
            log_success "Gitleaks secret audit PASSED cleanly! No leaks detected."
            exit "${EXIT_CODE_SUCCESS}"
        else
            log_error "Gitleaks detected secret leaks in codebase!"
            exit "${EXIT_CODE_ERROR}"
        fi
    fi
else
    log_error "Neither 'gitleaks' executable nor running Docker daemon was detected (fail-closed)."
    log_error "Install gitleaks (see README.md Section 8 / CONTRIBUTING.md) or start Docker to enforce secret scanning."
    exit "${EXIT_CODE_ERROR}"
fi
