#!/bin/bash
# ==============================================================================
# .agents/scripts/sign-matrix-state.sh
# Purpose: Operator-only utility to cryptographically sign
#          .agents/knowledge/os-matrix-state.json using the dedicated
#          Ed25519 [S] matrix-attestor subkey (WP-1 / WP-10).
# Security: Refuses execution inside CI / GitHub Actions environments.
#           Never writes or handles private keys inside the repository.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
STATE_FILE="$(get_matrix_state_file)"
SIG_FILE="${STATE_FILE}.asc"
PROFILES_MANIFEST="$(get_matrix_profiles_file)"
SIGNING_KEY="${MATRIX_SIGNING_KEY:-}"
COMMIT_SHA=""

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: ${0##*/} [OPTIONS]

Options:
  --signing-key <FPR!>        Dedicated matrix-attestor signing subkey fingerprint
                              (trailing '!' required; or set MATRIX_SIGNING_KEY)
  --commit <sha>              Expected commit SHA for matrix validation (default: HEAD)
  --state <path>              Path to os-matrix-state.json (default: repo state file)
  --output <path>             Output detached signature path (default: <state>.asc)
  --profiles-manifest <path>  Path to matrix-profiles.json
  -h, --help                  Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --signing-key)
            [[ $# -ge 2 ]] || usage "${EXIT_CODE_INVALID_ARGS}"
            SIGNING_KEY="$2"
            shift 2
            ;;
        --commit)
            [[ $# -ge 2 ]] || usage "${EXIT_CODE_INVALID_ARGS}"
            COMMIT_SHA="$2"
            shift 2
            ;;
        --state)
            [[ $# -ge 2 ]] || usage "${EXIT_CODE_INVALID_ARGS}"
            STATE_FILE="$2"
            SIG_FILE="${STATE_FILE}.asc"
            shift 2
            ;;
        --output)
            [[ $# -ge 2 ]] || usage "${EXIT_CODE_INVALID_ARGS}"
            SIG_FILE="$2"
            shift 2
            ;;
        --profiles-manifest)
            [[ $# -ge 2 ]] || usage "${EXIT_CODE_INVALID_ARGS}"
            PROFILES_MANIFEST="$2"
            shift 2
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown argument: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

# Fail-closed: strictly prohibit signing inside CI or automated runner contexts
if [[ "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" ]]; then
    log_fatal "BLOCKED: sign-matrix-state.sh MUST NOT be executed in CI / GitHub Actions (operator-only)."
fi

if [[ -z "${SIGNING_KEY}" ]]; then
    log_fatal "Missing --signing-key <MATRIX_SUB_FPR!> (or MATRIX_SIGNING_KEY env var)."
fi

if [[ ! "${SIGNING_KEY}" =~ ^[0-9A-Fa-f]{40}!$ ]]; then
    log_fatal "Signing key must be a 40-hex GPG subkey fingerprint ending with '!' (got '${SIGNING_KEY}')."
fi

if [[ ! -f "${STATE_FILE}" ]]; then
    log_fatal "Matrix state file not found: '${STATE_FILE}'."
fi

if [[ -z "${COMMIT_SHA}" ]]; then
    COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "")"
fi
if [[ -z "${COMMIT_SHA}" ]]; then
    log_fatal "Unable to determine commit SHA for matrix validation."
fi

if ! command -v gpg > /dev/null 2>&1; then
    log_fatal "gpg is required to sign matrix state."
fi

log_info "Validating schema v2, 8/8 docker_smoke + 8/8 real_host_e2e (reboot + live), and code_tree_hash before signing..."
if ! MATRIX_STATE_FILE="${STATE_FILE}" verify_all_targets_passed "${COMMIT_SHA}" "${PROFILES_MANIFEST}"; then
    log_fatal "Refusing to sign: matrix state failed fail-closed verification for commit '${COMMIT_SHA}'."
fi

tmp_sig="$(mktemp -p "$(dirname -- "${SIG_FILE}")")"
trap 'rm -f "${tmp_sig}"' EXIT

log_info "Creating detached ASCII-armored signature with subkey ${SIGNING_KEY}..."
gpg --batch --yes --armor --detach-sign \
    --local-user "${SIGNING_KEY}" \
    --output "${tmp_sig}" \
    "${STATE_FILE}"

chmod 644 "${tmp_sig}"
mv "${tmp_sig}" "${SIG_FILE}"
trap - EXIT

log_success "Signed matrix state written to: ${SIG_FILE}"
