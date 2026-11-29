#!/bin/bash
# ==============================================================================
# .agents/scripts/run-docker-matrix.sh
# Purpose: Execute containerized dry-run & unit tests across the 8 canonical
#          Linux OS targets. Records only 'docker_smoke' tier when --record is set.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
TARGET_CHOICE="all"
RECORD=false
DRY_RUN=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Run containerized dry-run and unit checks across the 8 canonical OS targets.
By default, does NOT modify os-matrix-state.json (avoids merge conflicts in worktrees).

Options:
  -t, --target <os_id|all>    Target OS (default: all)
  -n, --dry-run               Print container commands without executing
      --record                Record 'docker_smoke' status to os-matrix-state.json
      --no-record             Run tests without recording state (default)
  -h, --help                  Show this help message

Supported OS Targets (8):
  ubuntu-24.04     -> ubuntu:24.04
  ubuntu-26.04     -> ubuntu:rolling
  debian-13        -> debian:testing-slim
  almalinux-9      -> almalinux:9
  almalinux-10.3   -> almalinux:10-kitten
  centos-9-stream  -> quay.io/centos/centos:stream9
  centos-10-stream -> quay.io/centos/centos:stream10
  fedora-45        -> fedora:latest
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t | --target)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            TARGET_CHOICE="$2"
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
        ubuntu-24.04) echo "ubuntu:24.04" ;;
        ubuntu-26.04)
            if command -v docker > /dev/null 2>&1 && docker image inspect "ubuntu:26.04" > /dev/null 2>&1; then
                echo "ubuntu:26.04"
            else
                echo "ubuntu:rolling"
            fi
            ;;
        debian-13) echo "debian:testing-slim" ;;
        almalinux-9) echo "almalinux:9" ;;
        almalinux-10.3)
            if command -v docker > /dev/null 2>&1 && docker image inspect "almalinux:10.3" > /dev/null 2>&1; then
                echo "almalinux:10.3"
            else
                echo "almalinux:10-kitten"
            fi
            ;;
        centos-9-stream) echo "quay.io/centos/centos:stream9" ;;
        centos-10-stream) echo "quay.io/centos/centos:stream10" ;;
        fedora-45) echo "fedora:latest" ;;
        *) echo "" ;;
    esac
}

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

TOTAL_TESTS="${#TARGETS_TO_RUN[@]}"
PASSED_TESTS=0
FAILED_TESTS=0

log_info "Starting 8-OS Containerized Smoke & Unit Runner (${TOTAL_TESTS} target(s), record=${RECORD})..."

for target in "${TARGETS_TO_RUN[@]}"; do
    img="$(get_target_image "${target}")"
    if [[ -z "${img}" ]]; then
        log_error "No Docker image mapping configured for target '${target}'."
        FAILED_TESTS=$((FAILED_TESTS + 1))
        continue
    fi

    log_info "------------------------------------------------------------"
    log_info "Target: ${target} [Image: ${img}]"
    log_info "------------------------------------------------------------"

    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] docker run --rm -v \"${REPO_ROOT}:/work:ro\" -w /work \"${img}\" bash -c \"...\""
        PASSED_TESTS=$((PASSED_TESTS + 1))
        continue
    fi

    test_cmd="set -euo pipefail; mkdir -p /root/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test' > /root/.ssh/id_ed25519.pub && ./setup.sh --config config/server.conf.example --dry-run && ./deploy.sh --local --config config/server.conf.example --dry-run && if command -v python3 >/dev/null 2>&1; then tests/run_tests.sh; else for m in tests/test_backup_timestamp.sh tests/test_iam_resolution.sh tests/test_port_conflict.sh tests/test_cli_flags.sh tests/test_style_guide.sh; do bash \"\${m}\"; done; fi"

    if docker run --rm -v "${REPO_ROOT}:/work:ro" -w /work "${img}" bash -c "${test_cmd}"; then
        log_success "Target ${target} (${img}) PASSED docker_smoke validation!"
        PASSED_TESTS=$((PASSED_TESTS + 1))
        if [[ "${RECORD}" == true ]]; then
            update_os_test_status "${target}" "PASS" "${CURRENT_COMMIT}" "Docker smoke dry-run & tests passed in ${img}" "docker"
        fi
    else
        log_error "Target ${target} (${img}) FAILED docker_smoke validation!"
        FAILED_TESTS=$((FAILED_TESTS + 1))
        if [[ "${RECORD}" == true ]]; then
            update_os_test_status "${target}" "FAIL" "${CURRENT_COMMIT}" "Docker smoke dry-run & tests failed in ${img}" "docker"
        fi
    fi
done

log_info "============================================================"
log_info "Docker Matrix Summary: Total=${TOTAL_TESTS}, Passed=${PASSED_TESTS}, Failed=${FAILED_TESTS}"
log_info "============================================================"

if [[ "${FAILED_TESTS}" -gt 0 ]]; then
    exit "${EXIT_CODE_ERROR}"
else
    exit "${EXIT_CODE_SUCCESS}"
fi
