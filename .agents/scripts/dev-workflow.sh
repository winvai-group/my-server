#!/bin/bash
# ==============================================================================
# .agents/scripts/dev-workflow.sh
# Purpose: Unified DX & release workflow orchestrator automating worktree
#          creation, local quality gates, PRs to develop, and Release PRs
#          (develop -> main) with Ubuntu LTS Gatekeeper enforcement.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/workflow_pr.sh
source "${SCRIPT_DIR}/lib/workflow_pr.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"
DRY_RUN=false
FIX_MODE=false
AUTO_SQUASH=false
BRANCH_NAME=""
WORKTREE_PATH=""
BUMP_TYPE=""
VMWARE_MODE="--reclone"
REUSE_VALID_MATRIX=false
SUBCOMMAND=""

readonly REQUIRED_DEV_TOOLS=(
    "shellcheck"
    "shfmt"
    "actionlint"
    "yamllint"
    "ruff"
    "gitleaks"
    "kcov"
    "trivy"
    "docker"
    "gh"
)

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 <command> [OPTIONS]

Commands:
  doctor          Verify all 10 required DevSecOps CLI tools are installed (fail-closed)
  worktree-new    Fetch origin/develop, create a worktree/branch, and install Git hooks
  check           Run unified local quality gate (doctor, lint, test, audit, audit-secrets, trivy, sync-docs)
  pr-develop      Rebase onto origin/develop, run check, push, and open/update PR -> develop
  worktree-prune  Prune merged or stale worktrees via worktree-cleanup.sh --prune
  release-pr      Run check + Docker/VMware matrix + SemVer bump on chore/release-v<NEW_VER> -> develop PR
  promote-main    Verify active VERSION, CHANGELOG & Gatekeeper on develop and open Release PR -> main

Options:
  -b, --branch <name>       Target branch name for worktree-new (e.g. feat/my-change)
      --path <dir>          Custom directory for worktree-new
      --fix                 Auto-fix formatting & doc tables before check
      --auto-squash         Enable GitHub auto-merge (--squash) on pr-develop
      --bump <type>         SemVer bump for release-pr (patch | minor | major)
      --snapshot-revert     Use --snapshot-revert instead of --reclone for VMware matrix
      --reuse-valid-matrix  Reuse existing 8/8 VMware PASS (2 OS x 4 profiles, reboot + live) if active code_tree_hash matches
  -n, --dry-run             Preview commands without mutating Git, GitHub, or VMs
  -h, --help                Show this help message

Examples:
  $0 doctor
  $0 worktree-new --branch feat/hardening-update
  $0 check --fix
  $0 pr-develop --auto-squash
  $0 worktree-prune
  $0 release-pr --bump patch --reuse-valid-matrix
  $0 promote-main --dry-run
EOF
    exit "${exit_code}"
}

parse_args() {
    if [[ $# -eq 0 ]]; then
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            doctor | worktree-new | check | pr-develop | worktree-prune | release-pr | promote-main)
                if [[ -n "${SUBCOMMAND}" ]]; then
                    log_error "Unexpected extra command '$1' (already selected '${SUBCOMMAND}')."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                SUBCOMMAND="$1"
                shift 1
                ;;
            -b | --branch)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Missing or invalid value for $1."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                BRANCH_NAME="$2"
                shift 2
                ;;
            --path)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Missing or invalid value for $1."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                WORKTREE_PATH="$2"
                shift 2
                ;;
            --fix)
                FIX_MODE=true
                shift 1
                ;;
            --auto-squash)
                AUTO_SQUASH=true
                shift 1
                ;;
            --bump)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Missing or invalid value for $1 (expected: patch, minor, major)."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                BUMP_TYPE="$2"
                shift 2
                ;;
            --snapshot-revert)
                VMWARE_MODE="--snapshot-revert"
                shift 1
                ;;
            --reuse-valid-matrix)
                REUSE_VALID_MATRIX=true
                shift 1
                ;;
            -n | --dry-run)
                DRY_RUN=true
                shift 1
                ;;
            -h | --help)
                usage "${EXIT_CODE_SUCCESS}"
                ;;
            *)
                if [[ "${SUBCOMMAND}" == "worktree-new" && -z "${BRANCH_NAME}" && "${1:0:1}" != "-" ]]; then
                    BRANCH_NAME="$1"
                    shift 1
                elif [[ "${SUBCOMMAND}" == "release-pr" && -z "${BUMP_TYPE}" && "${1:0:1}" != "-" ]]; then
                    BUMP_TYPE="$1"
                    shift 1
                else
                    log_error "Unknown option or argument: $1"
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                ;;
        esac
    done

    if [[ -z "${SUBCOMMAND}" ]]; then
        log_error "A workflow subcommand is required."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi
}

check_required_tools() {
    local missing=()
    local tool
    local tool_path
    for tool in "${REQUIRED_DEV_TOOLS[@]}"; do
        if command -v "${tool}" > /dev/null 2>&1; then
            tool_path="$(command -v "${tool}")"
            log_info "Tool present: ${tool} (${tool_path})"
        else
            log_error "Missing required DevSecOps tool: ${tool}"
            missing+=("${tool}")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Toolchain preflight FAILED. Missing ${#missing[@]} required tool(s): ${missing[*]}"
        log_error "Install all 10 tools using the SHA-256-verified guide in README.md (Section 9) or CONTRIBUTING.md."
        exit "${EXIT_CODE_ERROR}"
    fi
    log_success "All ${#REQUIRED_DEV_TOOLS[@]} required DevSecOps CLI tools are present on PATH."
}

cmd_doctor() {
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] Verify required tools on PATH: ${REQUIRED_DEV_TOOLS[*]}"
        return 0
    fi
    check_required_tools
}

run_yaml_check() {
    if ! command -v yamllint > /dev/null 2>&1; then
        log_fatal "yamllint is required (fail-closed). See README.md Section 9 / CONTRIBUTING.md for installation."
    fi
    yamllint -c "${REPO_ROOT}/.yamllint.yml" \
        "${REPO_ROOT}/.github" "${REPO_ROOT}/.yamllint.yml" "${REPO_ROOT}/.pre-commit-config.yaml"
}

cmd_worktree_new() {
    if [[ -z "${BRANCH_NAME}" ]]; then
        log_error "worktree-new requires --branch <name> (e.g., feat/my-task)."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi
    if [[ "${BRANCH_NAME}" == "main" || "${BRANCH_NAME}" == "develop" ]]; then
        log_fatal "Refusing to create a feature worktree named '${BRANCH_NAME}'."
    fi

    local safe_dir="${BRANCH_NAME//\//-}"
    if [[ -z "${WORKTREE_PATH}" ]]; then
        WORKTREE_PATH="$(dirname "${REPO_ROOT}")/${safe_dir}"
    fi

    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] timeout 15s git -C '${REPO_ROOT}' fetch origin --prune"
        echo "[DRY-RUN] git -C '${REPO_ROOT}' worktree add -b '${BRANCH_NAME}' '${WORKTREE_PATH}' origin/develop"
        echo "[DRY-RUN] '${WORKTREE_PATH}/.agents/hooks/install-git-hooks.sh'"
        return 0
    fi

    log_info "Fetching latest origin/develop..."
    timeout 15s git -C "${REPO_ROOT}" fetch origin --prune

    if git -C "${REPO_ROOT}" show-ref --verify --quiet "refs/heads/${BRANCH_NAME}"; then
        log_fatal "Local branch '${BRANCH_NAME}' already exists."
    fi
    if [[ -e "${WORKTREE_PATH}" ]]; then
        log_fatal "Target worktree path already exists: '${WORKTREE_PATH}'."
    fi

    log_info "Creating worktree '${WORKTREE_PATH}' on branch '${BRANCH_NAME}' from origin/develop..."
    git -C "${REPO_ROOT}" worktree add -b "${BRANCH_NAME}" "${WORKTREE_PATH}" origin/develop
    "${WORKTREE_PATH}/.agents/hooks/install-git-hooks.sh"
    log_success "Worktree ready at: ${WORKTREE_PATH} (branch: ${BRANCH_NAME})"
}

cmd_check() {
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] Verify required tools on PATH: ${REQUIRED_DEV_TOOLS[*]}"
        if [[ "${FIX_MODE}" == true ]]; then
            echo "[DRY-RUN] ${SCRIPT_DIR}/format-code.sh --fix"
            echo "[DRY-RUN] ${SCRIPT_DIR}/sync-docs.sh --sync"
        fi
        echo "[DRY-RUN] Validate bash -n across all shell scripts, templates, and hooks"
        echo "[DRY-RUN] shellcheck -x -e SC1090,SC1091 (recursive find across *.sh, *.sh.template, and .agents/hooks/git-hooks/*)"
        echo "[DRY-RUN] ${SCRIPT_DIR}/audit-inline-python.sh"
        echo "[DRY-RUN] ${SCRIPT_DIR}/format-code.sh --check"
        echo "[DRY-RUN] yamllint -c .yamllint.yml .github .yamllint.yml .pre-commit-config.yaml"
        echo "[DRY-RUN] actionlint"
        echo "[DRY-RUN] ${REPO_ROOT}/tests/run_tests.sh"
        echo "[DRY-RUN] ${SCRIPT_DIR}/audit-magic-numbers.sh && ${SCRIPT_DIR}/audit-doc-sync.sh && ${SCRIPT_DIR}/audit-github.sh && ${SCRIPT_DIR}/sync-docs.sh --check"
        echo "[DRY-RUN] ${SCRIPT_DIR}/audit-secrets.sh"
        echo "[DRY-RUN] trivy sbom (allowlisted bundle + enrich-sbom.sh) && trivy fs --scanners secret --severity CRITICAL,HIGH --exit-code 1 --skip-dirs .git,coverage ."
        return 0
    fi

    log_info "Step 0/6: Verifying required DevSecOps toolchain and Git hooksPath (fail-closed)..."
    check_required_tools
    local hooks_path=""
    hooks_path="$(git -C "${REPO_ROOT}" config --get core.hooksPath 2> /dev/null || true)"
    if [[ "${hooks_path}" != ".agents/hooks/git-hooks" ]]; then
        log_error "Git core.hooksPath is '${hooks_path:-unset}' (expected '.agents/hooks/git-hooks'). Run: make hooks"
        exit "${EXIT_CODE_ERROR}"
    fi

    if [[ "${FIX_MODE}" == true ]]; then
        log_info "Running auto-fixers (shfmt --fix & sync-docs --sync)..."
        "${SCRIPT_DIR}/format-code.sh" --fix
        "${SCRIPT_DIR}/sync-docs.sh" --sync
    fi

    log_info "Step 1/6: Running syntax, ShellCheck, formatting, YAML lint, and actionlint..."
    local script_files=()
    mapfile -t script_files < <(
        find "${REPO_ROOT}" \( -name "*.sh" -o -name "*.sh.template" -o -path "*/.agents/hooks/git-hooks/*" \) \
            -not -path "*/.git/*" -not -path "*/coverage/*" -not -name "*.sample" | sort
    )
    local file
    for file in "${script_files[@]}"; do
        bash -n "${file}"
    done

    if ! command -v shellcheck > /dev/null 2>&1; then
        log_fatal "shellcheck is required (fail-closed). See README.md Section 9 / CONTRIBUTING.md for installation."
    fi
    (
        cd "${REPO_ROOT}"
        find . \( -name "*.sh" -o -name "*.sh.template" -o -path "./.agents/hooks/git-hooks/*" \) \
            -not -path "./.git/*" -not -path "./coverage/*" -not -name "*.sample" -print0 \
            | xargs -0 -P "$(nproc 2> /dev/null || echo 2)" -n 1 shellcheck -x -e SC1090,SC1091
    )

    "${SCRIPT_DIR}/audit-inline-python.sh"

    "${SCRIPT_DIR}/format-code.sh" --check
    run_yaml_check

    if ! command -v actionlint > /dev/null 2>&1; then
        log_fatal "actionlint is required (fail-closed). See README.md Section 9 / CONTRIBUTING.md for installation."
    fi
    (cd "${REPO_ROOT}" && actionlint)

    log_info "Step 2/6: Running unit & integration test suite..."
    "${REPO_ROOT}/tests/run_tests.sh"

    log_info "Step 3/6: Running production audits (Zero Magic Numbers, Doc Sync, GitHub Readiness)..."
    "${SCRIPT_DIR}/audit-magic-numbers.sh"
    "${SCRIPT_DIR}/audit-doc-sync.sh"
    "${SCRIPT_DIR}/audit-github.sh"

    log_info "Step 4/6: Verifying Russian/English config table sync..."
    "${SCRIPT_DIR}/sync-docs.sh" --check

    log_info "Step 5/6: Running secret leak audit (Gitleaks)..."
    "${SCRIPT_DIR}/audit-secrets.sh"

    log_info "Step 6/6: Running honest Trivy SBOM vulnerability scan + secondary secret scan..."
    if ! command -v trivy > /dev/null 2>&1; then
        log_fatal "trivy is required (fail-closed). See README.md Section 9 / CONTRIBUTING.md for installation."
    fi
    local trivy_tmp
    trivy_tmp="$(mktemp -d)"
    local active_ver
    active_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    (
        trap 'rm -rf "${trivy_tmp}"' EXIT
        "${SCRIPT_DIR}/build-release-bundle.sh" \
            --repo-root "${REPO_ROOT}" \
            --output "${trivy_tmp}/bundle.tar.gz" \
            --stage-dir "${trivy_tmp}/stage"
        trivy fs --format cyclonedx --output "${trivy_tmp}/sbom.cdx.json" "${trivy_tmp}/stage"
        "${SCRIPT_DIR}/enrich-sbom.sh" \
            --sbom "${trivy_tmp}/sbom.cdx.json" \
            --version "${active_ver}" \
            --archive "${trivy_tmp}/bundle.tar.gz" \
            --commit HEAD
        python3 - "${trivy_tmp}/sbom.cdx.json" << 'PYEOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    comps = json.load(f).get("components", [])
if not isinstance(comps, list) or len(comps) < 1:
    sys.stderr.write("ERROR: Empty SBOM (fail-closed).\n")
    sys.exit(1)
print(f"SBOM verified: {len(comps)} component(s).")
PYEOF
        trivy sbom --severity CRITICAL,HIGH --exit-code 1 "${trivy_tmp}/sbom.cdx.json"
        (cd "${REPO_ROOT}" && trivy fs --scanners secret --severity CRITICAL,HIGH --exit-code 1 --skip-dirs .git,coverage .)
    )

    log_success "Unified local quality gate (check) PASSED!"
}

cmd_pr_develop() {
    execute_pr_develop_flow "${REPO_ROOT}" "${DRY_RUN}" "${AUTO_SQUASH}" "cmd_check"
}

cmd_worktree_prune() {
    if [[ "${DRY_RUN}" == true ]]; then
        "${SCRIPT_DIR}/worktree-cleanup.sh" --dry-run
    else
        "${SCRIPT_DIR}/worktree-cleanup.sh" --prune
    fi
}

cmd_release_pr() {
    case "${BUMP_TYPE}" in
        patch | minor | major) ;;
        *)
            log_error "release-pr requires --bump <patch|minor|major> (got: '${BUMP_TYPE:-empty}')."
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac

    execute_release_pr_flow \
        "${REPO_ROOT}" "${SCRIPT_DIR}" "${DRY_RUN}" \
        "${BUMP_TYPE}" "${VMWARE_MODE}" "${REUSE_VALID_MATRIX}" "cmd_check"
}

cmd_promote_main() {
    execute_promote_main_flow "${REPO_ROOT}" "${SCRIPT_DIR}" "${DRY_RUN}"
}

main() {
    parse_args "$@"

    case "${SUBCOMMAND}" in
        doctor) cmd_doctor ;;
        worktree-new) cmd_worktree_new ;;
        check) cmd_check ;;
        pr-develop) cmd_pr_develop ;;
        worktree-prune) cmd_worktree_prune ;;
        release-pr) cmd_release_pr ;;
        promote-main) cmd_promote_main ;;
        *)
            log_error "Unsupported subcommand: ${SUBCOMMAND}"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
}

main "$@"
