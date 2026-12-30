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
MIN_COVERAGE="${MIN_COVERAGE:-0}"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -o, --output-dir <dir>    Directory to store coverage reports (default: coverage)
      --min-coverage <pct>  Minimum required line coverage percentage (default: MIN_COVERAGE env or 0)
  -h, --help                Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o | --output-dir)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                log_error "Missing directory for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --min-coverage)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                log_error "Missing percentage for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            MIN_COVERAGE="$2"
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

# Validate MIN_COVERAGE is a numeric percentage in 0..100 before running tests (fail-closed)
if [[ ! "${MIN_COVERAGE}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || awk -v v="${MIN_COVERAGE}" 'BEGIN { exit !(v >= 0 && v <= 100) ? 0 : 1 }'; then
    log_fatal "Invalid --min-coverage value '${MIN_COVERAGE}'; expected a number between 0 and 100."
fi

# Strict path validation: OUTPUT_DIR must resolve to a proper subdirectory INSIDE REPO_ROOT before any rm -rf
REAL_REPO_ROOT="$(
    python3 - "${REPO_ROOT}" << 'PYEOF'
import os
import sys
print(os.path.realpath(sys.argv[1]))
PYEOF
)"
REAL_OUTPUT_DIR="$(
    python3 - "${OUTPUT_DIR}" << 'PYEOF'
import os
import sys
print(os.path.realpath(sys.argv[1]))
PYEOF
)"
if [[ "${REAL_OUTPUT_DIR}" == "${REAL_REPO_ROOT}" || "${REAL_OUTPUT_DIR}" != "${REAL_REPO_ROOT}/"* ]]; then
    log_fatal "SAFETY GUARD: Refusing coverage cleanup outside repository root: '${OUTPUT_DIR}' -> '${REAL_OUTPUT_DIR}' (repo: '${REAL_REPO_ROOT}')."
fi
REL_OUT="${REAL_OUTPUT_DIR#"${REAL_REPO_ROOT}/"}"
if [[ -z "${REL_OUT}" || "${REL_OUT}" == "." || "${REL_OUT}" == *".."* ]]; then
    log_fatal "SAFETY GUARD: Invalid relative coverage output directory: '${REL_OUT}'."
fi

log_info "Starting Code Coverage Analysis for deploy.sh, setup.sh, lib/, and .agents/scripts/..."

ALPINE_IMAGE="alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
KCOV_IMAGE="kcov/kcov:v42@sha256:30c442617f3d8e040bf0ec2cba19cc2ee517b668f3a3d50b2d3de1c435138a8a"

# Clean previous coverage directory if exists
if [[ -d "${REAL_OUTPUT_DIR}" ]]; then
    rm -rf "${REAL_OUTPUT_DIR}" 2> /dev/null || docker run --rm -v "${REAL_REPO_ROOT}:/work" "${ALPINE_IMAGE}" rm -rf "/work/${REL_OUT}" 2> /dev/null || log_fatal "Failed to clean coverage directory '${REAL_OUTPUT_DIR}'."
fi
mkdir -p "${REAL_OUTPUT_DIR}"

CURRENT_UID="$(id -u)"
CURRENT_GID="$(id -g)"
INCLUDE_PATHS="${REAL_REPO_ROOT}/deploy.sh,${REAL_REPO_ROOT}/setup.sh,${REAL_REPO_ROOT}/lib,${REAL_REPO_ROOT}/.agents/scripts"

if command -v kcov > /dev/null 2>&1; then
    log_info "Executing kcov locally..."
    kcov --include-path="${INCLUDE_PATHS}" "${REAL_OUTPUT_DIR}" "${REAL_REPO_ROOT}/tests/run_tests.sh"
elif command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1; then
    log_info "Executing kcov via pinned container (${KCOV_IMAGE})..."
    # NOTE: kcov uses ptrace() to instrument child bash processes; seccomp=unconfined is required on kernels blocking ptrace by default.
    docker run --rm --security-opt seccomp=unconfined \
        -v "${REAL_REPO_ROOT}:/work" \
        -w /work \
        "${KCOV_IMAGE}" bash -c "
            set -euo pipefail
            mkdir -p /root/.ssh
            echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test' > /root/.ssh/id_ed25519.pub
            kcov --include-path='/work/deploy.sh,/work/setup.sh,/work/lib,/work/.agents/scripts' '/work/${REL_OUT}' /work/tests/run_tests.sh
            chown -R '${CURRENT_UID}:${CURRENT_GID}' '/work/${REL_OUT}'
        "
else
    log_fatal "Neither 'kcov' binary nor Docker daemon was found. Please install kcov or Docker."
fi

# Locate coverage.json (kcov-merged/coverage.json, or per-command directory)
COV_JSON=""
if [[ -f "${REAL_OUTPUT_DIR}/kcov-merged/coverage.json" ]]; then
    COV_JSON="${REAL_OUTPUT_DIR}/kcov-merged/coverage.json"
elif [[ -f "${REAL_OUTPUT_DIR}/coverage.json" ]]; then
    COV_JSON="${REAL_OUTPUT_DIR}/coverage.json"
else
    COV_JSON="$(find "${REAL_OUTPUT_DIR}" -name "coverage.json" 2> /dev/null | head -n 1 || true)"
fi

if [[ -f "${COV_JSON}" ]]; then
    python3 - "${COV_JSON}" "${MIN_COVERAGE}" << 'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
min_cov = float(sys.argv[2])

files = data.get("files", [])
print("\n" + "=" * 65)
print(f"{'MODULE':<35} {'COVERED':<10} {'TOTAL':<10} {'PERCENT':<10}")
print("-" * 65)
for item in sorted(files, key=lambda x: x.get("file", "")):
    fname = item.get("file", "").split("/")[-1]
    pct = item.get("percent_covered", "0.00") + "%"
    cov = item.get("covered_lines", "0")
    tot = item.get("total_lines", "0")
    print(f"{fname:<35} {cov:<10} {tot:<10} {pct:<10}")

total_pct = float(data.get("percent_covered", "0.00"))
total_cov = data.get("covered_lines", 0)
total_tot = data.get("total_lines", 0)
print("=" * 65)
print(f"{'OVERALL COVERAGE':<35} {total_cov:<10} {total_tot:<10} {total_pct:.2f}%")
print("=" * 65 + "\n")

if min_cov > 0 and total_pct < min_cov:
    sys.stderr.write(f"ERROR: Overall coverage {total_pct:.2f}% is below required threshold {min_cov:.2f}%.\n")
    sys.exit(1)

# Per-module floor ratchet across all 15 core runtime/deploy/verify modules (WP-4 / M-7)
# Note: lib/phase1_iam.sh, lib/phase5_nginx.sh, and lib/phase5_doh_nginx.sh mutate /etc & systemd
#       and are covered end-to-end on clean Ubuntu 24.04 & 26.04 VMware clones (8/8 matrix).
module_floors = {
    "deploy.sh": 48.0,
    "setup.sh": 63.0,
    "lib/common.sh": 53.0,
    "lib/deploy_profile.sh": 81.0,
    "lib/deploy_ssh.sh": 70.0,
    "lib/phase1_iam.sh": 35.0,
    "lib/phase2_ssh.sh": 64.0,
    "lib/phase3_perimeter.sh": 84.0,
    "lib/phase4_kernel.sh": 74.0,
    "lib/phase5_doh_nginx.sh": 18.0,
    "lib/phase5_nginx.sh": 22.0,
    "lib/phase6_audit.sh": 90.0,
    "lib/verify.sh": 88.0,
    "lib/verify_network.sh": 82.0,
    "lib/verify_system.sh": 83.0,
}
floor_failures = []
for mod_suffix, floor in module_floors.items():
    matches = [item for item in files if item.get("file", "").endswith(mod_suffix)]
    if not matches:
        floor_failures.append(f"{mod_suffix}: missing from coverage report (floor >= {floor:.1f}%)")
        continue
    actual = float(matches[0].get("percent_covered", "0.00"))
    if actual < floor:
        floor_failures.append(f"{mod_suffix}: {actual:.2f}% < floor {floor:.1f}%")
if floor_failures:
    sys.stderr.write("ERROR: Per-module coverage floor(s) violated:\n")
    for ff in floor_failures:
        sys.stderr.write(f"  - {ff}\n")
    sys.exit(1)
PYEOF
    log_success "Code coverage reports generated successfully in: ${REAL_OUTPUT_DIR}"
    log_info "HTML Dashboard: ${REAL_OUTPUT_DIR}/index.html"
else
    log_fatal "Coverage run finished, but coverage.json summary file was not found (fail-closed)."
fi
