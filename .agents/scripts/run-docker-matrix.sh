#!/bin/bash
# ==============================================================================
# .agents/scripts/run-docker-matrix.sh
# Purpose: Execute containerized multi-profile dry-run & unit tests across the
#          2 canonical Ubuntu LTS targets (24.04 & 26.04) x 4 required profiles.
#          Records per-profile 'docker_smoke' status when --record is set.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
PROFILES_MANIFEST="$(get_matrix_profiles_file)"
TARGET_CHOICE="all"
PROFILE_CHOICE="all"
RECORD=false
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Run containerized dry-run validation for every selected profile and 1 full unit
test suite per Ubuntu LTS target.

Options:
  -t, --target <os_id|all>        Target OS (default: all)
  -p, --profiles <all|id1,id2>    Profiles to validate (default: all required profiles)
      --profile <id>              Shorthand for single-profile validation
      --profiles-manifest <path>  Path to matrix-profiles.json (default: .agents/knowledge/matrix-profiles.json)
  -n, --dry-run                   Print container commands without executing
      --record                    Record per-profile 'docker_smoke' status to os-matrix-state.json
      --no-record                 Run tests without recording state (default)
  -h, --help                      Show this help message

Supported OS Targets (2):
  ubuntu-24.04     -> ubuntu:24.04
  ubuntu-26.04     -> ubuntu:26.04
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t | --target)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            TARGET_CHOICE="$2"
            shift 2
            ;;
        -p | --profiles | --profile)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILE_CHOICE="$2"
            shift 2
            ;;
        --profiles-manifest)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILES_MANIFEST="$2"
            shift 2
            ;;
        -n | --dry-run)
            DRY_RUN=true
            shift 1
            ;;
        --record)
            RECORD=true
            shift 1
            ;;
        --no-record)
            RECORD=false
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

get_target_image() {
    local target="$1"
    case "${target}" in
        ubuntu-24.04) echo "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09" ;;
        ubuntu-26.04) echo "ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd" ;;
        *) echo "" ;;
    esac
}

validate_matrix_profiles_manifest "${PROFILES_MANIFEST}" || log_fatal "Invalid matrix profiles manifest: '${PROFILES_MANIFEST}'."

SELECTED_PROFILES=()
mapfile -t SELECTED_PROFILES < <(resolve_matrix_profiles "${PROFILES_MANIFEST}" "${PROFILE_CHOICE}")

if [[ "${DRY_RUN}" == false ]] && ! command -v docker > /dev/null 2>&1; then
    log_fatal "Docker is required to run the containerized OS matrix test suite."
fi

CURRENT_COMMIT="working-tree"
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    CURRENT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "working-tree")"
fi

TARGETS_TO_RUN=()
if [[ "${TARGET_CHOICE}" == "all" ]]; then
    TARGETS_TO_RUN=("${REQUIRED_OS_TARGETS[@]}")
else
    valid=false
    for t in "${REQUIRED_OS_TARGETS[@]}"; do
        if [[ "${t}" == "${TARGET_CHOICE}" ]]; then
            valid=true
            break
        fi
    done
    if [[ "${valid}" == false ]]; then
        log_error "Invalid target: '${TARGET_CHOICE}'."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi
    TARGETS_TO_RUN=("${TARGET_CHOICE}")
fi

ABS_MANIFEST="$(
    python3 - "${PROFILES_MANIFEST}" << 'PYEOF'
import os
import sys
print(os.path.abspath(sys.argv[1]))
PYEOF
)"
PROFILE_CSV="$(
    IFS=,
    echo "${SELECTED_PROFILES[*]}"
)"
TOTAL_RUNS=$((${#TARGETS_TO_RUN[@]} * ${#SELECTED_PROFILES[@]}))
PASSED_RUNS=0
FAILED_RUNS=0

log_info "Starting Ubuntu LTS Multi-Profile Docker Smoke Runner (${#TARGETS_TO_RUN[@]} OS x ${#SELECTED_PROFILES[@]} profile(s) = ${TOTAL_RUNS}, record=${RECORD})..."

for target in "${TARGETS_TO_RUN[@]}"; do
    img="$(get_target_image "${target}")"
    if [[ -z "${img}" ]]; then
        log_error "No Docker image mapping configured for target '${target}'."
        FAILED_RUNS=$((FAILED_RUNS + ${#SELECTED_PROFILES[@]}))
        continue
    fi

    log_info "------------------------------------------------------------"
    log_info "Target: ${target} | Profiles: ${PROFILE_CSV} | Image: ${img}"
    log_info "------------------------------------------------------------"

    if [[ "${DRY_RUN}" == true ]]; then
        for pid in "${SELECTED_PROFILES[@]}"; do
            echo "[DRY-RUN] docker (${target}) profile='${pid}': generate-test-conf.sh --json-stdin && ./setup.sh --dry-run && ./deploy.sh --local --dry-run"
            PASSED_RUNS=$((PASSED_RUNS + 1))
        done
        echo "[DRY-RUN] docker (${target}): tests/run_tests.sh (once per OS, module count >= 20)"
        continue
    fi

    docker_mounts=(
        -v "${REPO_ROOT}:/work:ro"
        -v "${ABS_MANIFEST}:/tmp/matrix-profiles.json:ro"
    )
    if [[ -f "${REPO_ROOT}/.git" ]]; then
        common_git_dir=""
        common_git_dir="$(git -C "${REPO_ROOT}" rev-parse --path-format=absolute --git-common-dir 2> /dev/null || true)"
        if [[ -n "${common_git_dir}" && -d "${common_git_dir}" ]]; then
            docker_mounts+=(-v "${common_git_dir}:${common_git_dir}:ro")
        fi
    fi

    # shellcheck disable=SC2016
    test_cmd='
set -euo pipefail
apt-get update -qq > /dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 git jq > /dev/null
git -C / config --global --add safe.directory /work
mkdir -p /root/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > /root/.ssh/id_ed25519.pub
IFS="," read -r -a PROFS <<< "${MATRIX_PROFILE_CSV}"
for pid in "${PROFS[@]}"; do
    tmp_conf="/tmp/matrix-${MATRIX_OS_ID}-${pid}.conf"
    ov_json="$(python3 - /tmp/matrix-profiles.json "${pid}" << PYEOF
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    print(json.dumps(json.load(f)["profiles"][sys.argv[2]]["overrides"]))
PYEOF
)"
    printf "%s" "${ov_json}" | .agents/scripts/generate-test-conf.sh --output "${tmp_conf}" --json-stdin
    ./setup.sh --config "${tmp_conf}" --dry-run
    ./deploy.sh --local --config "${tmp_conf}" --dry-run
    rm -f "${tmp_conf}"
    echo "PROFILE_DRYRUN_PASS:${pid}"
done
rc=0
out="$(tests/run_tests.sh)" || rc=$?
printf "%s\n" "${out}"
if [[ "${rc}" -ne 0 ]]; then
    exit "${rc}"
fi
count="$(printf "%s\n" "${out}" | awk "/^Total Test Modules :/ {print \$NF}")"
if [[ -z "${count}" || "${count}" -lt 20 ]]; then
    echo "ERROR: Expected >= 20 test modules executed, got ${count:-0}." >&2
    exit 1
fi
'

    if docker run --rm \
        "${docker_mounts[@]}" \
        -e "MATRIX_OS_ID=${target}" \
        -e "MATRIX_PROFILE_CSV=${PROFILE_CSV}" \
        -w /work "${img}" bash -c "${test_cmd}"; then
        for pid in "${SELECTED_PROFILES[@]}"; do
            log_success "Target ${target} profile '${pid}' (${img}) PASSED docker_smoke validation!"
            PASSED_RUNS=$((PASSED_RUNS + 1))
            if [[ "${RECORD}" == true ]]; then
                update_os_profile_status "${target}" "${pid}" "PASS" "${CURRENT_COMMIT}" "Docker smoke dry-run & unit tests passed in ${img}" "docker" "docker-runner" "false" "false" "${PROFILES_MANIFEST}"
            fi
        done
    else
        for pid in "${SELECTED_PROFILES[@]}"; do
            log_error "Target ${target} profile '${pid}' (${img}) FAILED docker_smoke validation!"
            FAILED_RUNS=$((FAILED_RUNS + 1))
            if [[ "${RECORD}" == true ]]; then
                update_os_profile_status "${target}" "${pid}" "FAIL" "${CURRENT_COMMIT}" "Docker smoke dry-run or unit tests failed in ${img}" "docker" "docker-runner" "false" "false" "${PROFILES_MANIFEST}"
            fi
        done
    fi
done

log_info "============================================================"
log_info "Docker Matrix Summary: Total=${TOTAL_RUNS}, Passed=${PASSED_RUNS}, Failed=${FAILED_RUNS}"
log_info "============================================================"

if [[ "${FAILED_RUNS}" -gt 0 ]]; then
    exit "${EXIT_CODE_ERROR}"
else
    exit "${EXIT_CODE_SUCCESS}"
fi
