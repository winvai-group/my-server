#!/bin/bash
# ==============================================================================
# .agents/scripts/run-docker-matrix.sh
# Purpose: Execute containerized dry-run & unit tests across the 2 canonical
#          Ubuntu LTS OS targets (24.04 & 26.04). Records only 'docker_smoke'
#          tier when --record is set.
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

Run containerized dry-run and unit checks across the 2 canonical Ubuntu LTS targets.
By default, does NOT modify os-matrix-state.json (avoids merge conflicts in worktrees).

Options:
  -t, --target <os_id|all>    Target OS (default: all)
  -n, --dry-run               Print container commands without executing
      --record                Record 'docker_smoke' status to os-matrix-state.json
      --no-record             Run tests without recording state (default)
  -h, --help                  Show this help message

Supported OS Targets (2):
  ubuntu-24.04     -> ubuntu:24.04
  ubuntu-26.04     -> ubuntu:26.04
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
        ubuntu-24.04) echo "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09" ;;
        ubuntu-26.04) echo "ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd" ;;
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

log_info "Starting Ubuntu LTS (2-OS) Containerized Smoke & Unit Runner (${TOTAL_TESTS} target(s), record=${RECORD})..."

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

    docker_mounts=(-v "${REPO_ROOT}:/work:ro")
    if [[ -f "${REPO_ROOT}/.git" ]]; then
        common_git_dir=""
        common_git_dir="$(git -C "${REPO_ROOT}" rev-parse --path-format=absolute --git-common-dir 2> /dev/null || true)"
        if [[ -n "${common_git_dir}" && -d "${common_git_dir}" ]]; then
            docker_mounts+=(-v "${common_git_dir}:${common_git_dir}:ro")
        fi
    fi

    test_cmd="set -euo pipefail; apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 git jq >/dev/null; git -C / config --global --add safe.directory /work; mkdir -p /root/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test' > /root/.ssh/id_ed25519.pub && ./setup.sh --config config/server.conf.example --dry-run && ./deploy.sh --local --config config/server.conf.example --dry-run && rc=0 && { out=\"\$(tests/run_tests.sh)\" || rc=\$?; } && printf '%s\n' \"\${out}\" && [[ \"\${rc}\" -eq 0 ]] && count=\"\$(printf '%s\n' \"\${out}\" | awk '/^Total Test Modules :/ {print \$NF}')\" && [[ -n \"\${count}\" && \"\${count}\" -ge 14 ]]"

    if docker run --rm "${docker_mounts[@]}" -w /work "${img}" bash -c "${test_cmd}"; then
        log_success "Target ${target} (${img}) PASSED docker_smoke validation!"
        PASSED_TESTS=$((PASSED_TESTS + 1))
        if [[ "${RECORD}" == true ]]; then
            update_os_test_status "${target}" "PASS" "${CURRENT_COMMIT}" "Docker smoke dry-run & tests passed in ${img}" "docker" "docker-runner"
        fi
    else
        log_error "Target ${target} (${img}) FAILED docker_smoke validation!"
        FAILED_TESTS=$((FAILED_TESTS + 1))
        if [[ "${RECORD}" == true ]]; then
            update_os_test_status "${target}" "FAIL" "${CURRENT_COMMIT}" "Docker smoke dry-run & tests failed in ${img}" "docker" "docker-runner"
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
