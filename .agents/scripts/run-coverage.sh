#!/bin/bash
# ==============================================================================
# .agents/scripts/run-coverage.sh
# Purpose: Execute test suite under kcov and generate HTML/JSON test coverage
#          metrics for lib/*.sh shell modules.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
OUTPUT_DIR="${REPO_ROOT}/coverage"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -o, --output-dir <dir>    Directory to store coverage reports (default: coverage)
  -h, --help                Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o | --output-dir)
            OUTPUT_DIR="$2"
            shift 2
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

log_info "Starting Code Coverage Analysis for lib/*.sh..."

# Clean previous coverage directory if exists
if [[ -d "${OUTPUT_DIR}" ]]; then
    rm -rf "${OUTPUT_DIR}" 2> /dev/null || docker run --rm -v "${REPO_ROOT}:/work" alpine rm -rf "/work/${OUTPUT_DIR#"${REPO_ROOT}/"}" 2> /dev/null || true
fi
mkdir -p "${OUTPUT_DIR}"

CURRENT_UID="$(id -u)"
CURRENT_GID="$(id -g)"

if command -v kcov > /dev/null 2>&1; then
    log_info "Executing kcov locally..."
    kcov --include-path="${REPO_ROOT}/lib" "${OUTPUT_DIR}" "${REPO_ROOT}/tests/run_tests.sh"
elif command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1; then
    KCOV_IMAGE="kcov/kcov:v43"
    log_info "Executing kcov via container (${KCOV_IMAGE})..."
    rel_out="${OUTPUT_DIR#"${REPO_ROOT}/"}"
    docker run --rm --security-opt seccomp=unconfined \
        -v "${REPO_ROOT}:/work" \
        -w /work \
        "${KCOV_IMAGE}" bash -c "
            mkdir -p /root/.ssh &&
            echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test' > /root/.ssh/id_ed25519.pub &&
            kcov --include-path=/work/lib '/work/${rel_out}' /work/tests/run_tests.sh &&
            chown -R ${CURRENT_UID}:${CURRENT_GID} '/work/${rel_out}'
        "
else
    log_fatal "Neither 'kcov' binary nor Docker daemon was found. Please install kcov or Docker."
fi

# Locate coverage.json (kcov-merged/coverage.json, or per-command directory)
COV_JSON=""
if [[ -f "${OUTPUT_DIR}/kcov-merged/coverage.json" ]]; then
    COV_JSON="${OUTPUT_DIR}/kcov-merged/coverage.json"
elif [[ -f "${OUTPUT_DIR}/coverage.json" ]]; then
    COV_JSON="${OUTPUT_DIR}/coverage.json"
else
    COV_JSON="$(find "${OUTPUT_DIR}" -name "coverage.json" 2> /dev/null | head -n 1 || true)"
fi

if [[ -f "${COV_JSON}" ]]; then
    python3 -c "
import json, sys

with open(sys.argv[1], 'r', encoding='utf-8') as f:
    data = json.load(f)

files = data.get('files', [])
print('\n' + '=' * 65)
print(f'{\"MODULE\":<35} {\"COVERED\":<10} {\"TOTAL\":<10} {\"PERCENT\":<10}')
print('-' * 65)
for item in sorted(files, key=lambda x: x.get('file', '')):
    fname = item.get('file', '').split('/')[-1]
    pct = item.get('percent_covered', '0.00') + '%'
    cov = item.get('covered_lines', '0')
    tot = item.get('total_lines', '0')
    print(f'{fname:<35} {cov:<10} {tot:<10} {pct:<10}')

total_pct = data.get('percent_covered', '0.00')
total_cov = data.get('covered_lines', 0)
total_tot = data.get('total_lines', 0)
print('=' * 65)
print(f'{\"OVERALL COVERAGE\":<35} {total_cov:<10} {total_tot:<10} {total_pct}%')
print('=' * 65 + '\n')
" "${COV_JSON}"
    log_success "Code coverage reports generated successfully in: ${OUTPUT_DIR}"
    log_info "HTML Dashboard: ${OUTPUT_DIR}/index.html"
else
    log_warn "Coverage run finished, but coverage.json summary file was not found."
fi
