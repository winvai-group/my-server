#!/bin/bash
# ==============================================================================
# .agents/scripts/format-code.sh
# Purpose: Auto-format or check shell scripts using shfmt with Google Shell Style
#          flags (-i 4 -ci -bn -sr).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
MODE="check"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -c, --check    Check shell scripts formatting without modifying files (default)
  -f, --fix      Format shell scripts in-place
  -h, --help     Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c | --check)
            MODE="check"
            shift 1
            ;;
        -f | --fix)
            MODE="fix"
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

# Resolve shfmt binary or container runner
SHFMT_CMD=()
if command -v shfmt > /dev/null 2>&1; then
    SHFMT_CMD=(shfmt)
elif [[ -x "${HOME}/.local/bin/shfmt" ]]; then
    SHFMT_CMD=("${HOME}/.local/bin/shfmt")
elif command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1; then
    SHFMT_CMD=(docker run --rm -v "${REPO_ROOT}:/work" -w /work "mvdan/shfmt:v3.14.1@sha256:8c06884a35683d8763fba6c0d9484d11a61a96da65f8d497d6f625825a6043f2")
else
    log_error "Neither 'shfmt' binary nor running Docker daemon was detected (fail-closed)."
    log_error "Install shfmt (see README.md Section 9 / CONTRIBUTING.md) or start Docker to enforce formatting."
    exit "${EXIT_CODE_ERROR}"
fi

# Collect shell scripts to format
mapfile -t FILES_TO_FORMAT < <(
    find "${REPO_ROOT}" \( -name "*.sh" -o -path "*/.agents/hooks/git-hooks/*" \) \
        -not -path "*/.git/*" \
        -not -path "*/coverage/*" \
        -not -name "*.sample" \
        -not -name "*.template" | sort
)

if [[ ${#FILES_TO_FORMAT[@]} -eq 0 ]]; then
    log_info "No shell scripts found to format."
    exit "${EXIT_CODE_SUCCESS}"
fi

# Google Shell Style Flags:
# -i 4: indent 4 spaces
# -ci: indent switch cases
# -bn: binary operators at start of line
# -sr: redirect operators followed by space
SHFMT_FLAGS=(-i 4 -ci -bn -sr)

REL_FILES=()
for f in "${FILES_TO_FORMAT[@]}"; do
    REL_FILES+=("${f#"${REPO_ROOT}/"}")
done

if [[ "${MODE}" == "fix" ]]; then
    log_info "Formatting ${#FILES_TO_FORMAT[@]} shell script(s) with Google Shell Style (-i 4 -ci -bn -sr)..."
    if [[ "${SHFMT_CMD[0]}" == "docker" ]]; then
        "${SHFMT_CMD[@]}" "${SHFMT_FLAGS[@]}" -w "${REL_FILES[@]}"
    else
        "${SHFMT_CMD[@]}" "${SHFMT_FLAGS[@]}" -w "${FILES_TO_FORMAT[@]}"
    fi
    log_success "All shell scripts successfully formatted."
    exit "${EXIT_CODE_SUCCESS}"
else
    log_info "Checking formatting for ${#FILES_TO_FORMAT[@]} shell script(s)..."
    diff_out=""
    if [[ "${SHFMT_CMD[0]}" == "docker" ]]; then
        diff_out="$("${SHFMT_CMD[@]}" "${SHFMT_FLAGS[@]}" -d "${REL_FILES[@]}" 2>&1 || true)"
    else
        diff_out="$("${SHFMT_CMD[@]}" "${SHFMT_FLAGS[@]}" -d "${FILES_TO_FORMAT[@]}" 2>&1 || true)"
    fi

    if [[ -z "${diff_out}" ]]; then
        log_success "All ${#FILES_TO_FORMAT[@]} shell scripts adhere to Google Shell Style formatting!"
        exit "${EXIT_CODE_SUCCESS}"
    else
        echo "${diff_out}"
        log_error "Formatting check failed. Run: .agents/scripts/format-code.sh --fix"
        exit "${EXIT_CODE_ERROR}"
    fi
fi
