#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_cli_flags.sh
# Purpose: Comprehensive validation suite for CLI flags and argument parsing.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"
# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

test_help_flags() {
    echo "=== Running Help Flag Tests ==="

    local output code

    # deploy.sh -h
    code=0
    output="$("${REPO_ROOT}/deploy.sh" -h 2>&1)" || code=$?
    assert_equals "0" "${code}" "deploy.sh -h exits with code 0"
    assert_match "Usage: .*deploy\.sh \[OPTIONS\]" "${output}" "deploy.sh -h outputs usage text"

    # deploy.sh --help
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --help 2>&1)" || code=$?
    assert_equals "0" "${code}" "deploy.sh --help exits with code 0"
    assert_match "Usage: .*deploy\.sh \[OPTIONS\]" "${output}" "deploy.sh --help outputs usage text"
    assert_match "--reset-host-keys" "${output}" "deploy.sh --help documents --reset-host-keys flag"

    # setup.sh -h
    code=0
    output="$("${REPO_ROOT}/setup.sh" -h 2>&1)" || code=$?
    assert_equals "0" "${code}" "setup.sh -h exits with code 0"
    assert_match "Usage: .*setup\.sh \[OPTIONS\]" "${output}" "setup.sh -h outputs usage text"

    # setup.sh --help
    code=0
    output="$("${REPO_ROOT}/setup.sh" --help 2>&1)" || code=$?
    assert_equals "0" "${code}" "setup.sh --help exits with code 0"
    assert_match "Usage: .*setup\.sh \[OPTIONS\]" "${output}" "setup.sh --help outputs usage text"
}

test_invalid_options() {
    echo "=== Running Invalid Option Tests ==="

    local output code

    # deploy.sh unknown option
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --invalid-flag 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --invalid-flag exits with EXIT_ERR_ARGS (1)"
    assert_match "Unknown option: --invalid-flag" "${output}" "deploy.sh reports unknown option"

    # deploy.sh unknown short option
    code=0
    output="$("${REPO_ROOT}/deploy.sh" -z 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh -z exits with EXIT_ERR_ARGS (1)"

    # setup.sh unknown option
    code=0
    output="$("${REPO_ROOT}/setup.sh" --invalid-flag 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --invalid-flag exits with EXIT_ERR_ARGS (1)"
    assert_match "Unknown option: --invalid-flag" "${output}" "setup.sh reports unknown option"

    # setup.sh unknown short option
    code=0
    output="$("${REPO_ROOT}/setup.sh" -z 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh -z exits with EXIT_ERR_ARGS (1)"
}

test_missing_arguments() {
    echo "=== Running Missing Argument Tests ==="

    local output code

    # deploy.sh --config without arg
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --config 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --config without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a valid file path" "${output}" "deploy.sh --config reports missing path"

    # deploy.sh --phase without arg
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --phase 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --phase without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a phase number" "${output}" "deploy.sh --phase reports missing phase"

    # deploy.sh --rollback without arg
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --rollback 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --rollback without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a backup directory" "${output}" "deploy.sh --rollback reports missing dir"

    # setup.sh --config without arg
    code=0
    output="$("${REPO_ROOT}/setup.sh" --config 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --config without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a valid file path" "${output}" "setup.sh --config reports missing path"

    # setup.sh --phase without arg
    code=0
    output="$("${REPO_ROOT}/setup.sh" --phase 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --phase without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a phase number" "${output}" "setup.sh --phase reports missing phase"

    # setup.sh --rollback without arg
    code=0
    output="$("${REPO_ROOT}/setup.sh" --rollback 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --rollback without arg exits with EXIT_ERR_ARGS (1)"
    assert_match "requires a backup directory" "${output}" "setup.sh --rollback reports missing dir"
}

test_phase_range_validation() {
    echo "=== Running Phase Range Validation Tests ==="

    local output code

    # deploy.sh --phase out of range
    for bad_phase in 0 7 99 -1 abc; do
        code=0
        output="$("${REPO_ROOT}/deploy.sh" --phase "${bad_phase}" 2>&1)" || code=$?
        assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --phase '${bad_phase}' rejected with EXIT_ERR_ARGS (1)"
    done

    # setup.sh --phase out of range
    for bad_phase in 0 7 99 -1 abc; do
        code=0
        output="$("${REPO_ROOT}/setup.sh" --phase "${bad_phase}" 2>&1)" || code=$?
        assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --phase '${bad_phase}' rejected with EXIT_ERR_ARGS (1)"
    done
}

test_mutually_exclusive_flags() {
    echo "=== Running Mutually Exclusive Flags Tests ==="

    local output code

    # deploy.sh --phase and --verify
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --phase 1 --verify 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --phase and --verify rejected with EXIT_ERR_ARGS (1)"
    assert_match "mutually exclusive" "${output}" "deploy.sh reports mutual exclusivity"

    # deploy.sh --phase and --rollback
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --phase 2 --rollback /tmp 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --phase and --rollback rejected with EXIT_ERR_ARGS (1)"

    # deploy.sh --verify and --rollback
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --verify --rollback /tmp 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --verify and --rollback rejected with EXIT_ERR_ARGS (1)"

    # setup.sh --phase and --verify
    code=0
    output="$("${REPO_ROOT}/setup.sh" --phase 1 --verify 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --phase and --verify rejected with EXIT_ERR_ARGS (1)"
    assert_match "mutually exclusive" "${output}" "setup.sh reports mutual exclusivity"

    # setup.sh --phase and --rollback
    code=0
    output="$("${REPO_ROOT}/setup.sh" --phase 2 --rollback /tmp 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --phase and --rollback rejected with EXIT_ERR_ARGS (1)"

    # setup.sh --verify and --rollback
    code=0
    output="$("${REPO_ROOT}/setup.sh" --verify --rollback /tmp 2>&1)" || code=$?
    assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --verify and --rollback rejected with EXIT_ERR_ARGS (1)"
}

test_valid_dry_run_flags() {
    echo "=== Running Valid Dry-Run Flag Tests ==="

    local output code
    local example_conf="${REPO_ROOT}/config/server.conf.example"

    # Ensure test environment has an SSH public key for server.conf.example validation
    local dummy_key_created=false
    if [[ ! -f "${HOME}/.ssh/id_ed25519.pub" ]]; then
        mkdir -p "${HOME}/.ssh"
        chmod 700 "${HOME}/.ssh"
        echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${HOME}/.ssh/id_ed25519.pub"
        chmod 644 "${HOME}/.ssh/id_ed25519.pub"
        dummy_key_created=true
    fi

    # setup.sh --config <example> --dry-run
    code=0
    output="$("${REPO_ROOT}/setup.sh" --config "${example_conf}" --dry-run 2>&1)" || code=$?
    assert_equals "0" "${code}" "setup.sh --dry-run exits with code 0"
    assert_match "DRY RUN SIMULATION" "${output}" "setup.sh outputs dry run banner"
    assert_match "Phases 1 through 6 will be executed" "${output}" "setup.sh plans all phases by default"

    # setup.sh --config <example> --dry-run --phase <1-6>
    for phase_num in 1 2 3 4 5 6; do
        code=0
        output="$("${REPO_ROOT}/setup.sh" --config "${example_conf}" --dry-run --phase "${phase_num}" 2>&1)" || code=$?
        assert_equals "0" "${code}" "setup.sh --dry-run --phase ${phase_num} exits with code 0"
        assert_match "Phase ${phase_num} will be executed" "${output}" "setup.sh records exact targeted phase ${phase_num}"
    done

    # deploy.sh --local --config <example> --dry-run
    code=0
    output="$("${REPO_ROOT}/deploy.sh" --local --config "${example_conf}" --dry-run 2>&1)" || code=$?
    assert_equals "0" "${code}" "deploy.sh --local --dry-run exits with code 0"
    assert_match "DRY RUN SIMULATION" "${output}" "deploy.sh delegates dry run to setup.sh"

    if [[ "${dummy_key_created}" == true ]]; then
        rm -f "${HOME}/.ssh/id_ed25519.pub"
    fi
}

test_agent_scripts_cli_flags() {
    echo "=== Running Agent Tooling CLI Flags Tests ==="

    local output code
    local scripts_to_test=(
        ".agents/scripts/audit-magic-numbers.sh"
        ".agents/scripts/audit-secrets.sh"
        ".agents/scripts/dev-workflow.sh"
        ".agents/scripts/format-code.sh"
        ".agents/scripts/gatekeeper-main.sh"
        ".agents/scripts/run-coverage.sh"
        ".agents/scripts/run-cd-deploy.sh"
        ".agents/scripts/run-docker-matrix.sh"
        ".agents/scripts/run-os-matrix.sh"
        ".agents/scripts/run-vmware-matrix.sh"
        ".agents/scripts/sync-docs.sh"
        ".agents/scripts/verify-live-server.sh"
        ".agents/scripts/worktree-cleanup.sh"
    )

    for script_rel in "${scripts_to_test[@]}"; do
        local script_path="${REPO_ROOT}/${script_rel}"
        local sname
        sname="$(basename "${script_rel}")"

        # -h flag
        code=0
        output="$("${script_path}" -h 2>&1)" || code=$?
        assert_equals "0" "${code}" "${sname} -h exits with code 0"
        assert_match "Usage:" "${output}" "${sname} -h outputs usage text"

        # --help flag
        code=0
        output="$("${script_path}" --help 2>&1)" || code=$?
        assert_equals "0" "${code}" "${sname} --help exits with code 0"
        assert_match "Usage:" "${output}" "${sname} --help outputs usage text"

        # Invalid option (-z)
        code=0
        output="$("${script_path}" -z 2>&1)" || code=$?
        assert_equals "3" "${code}" "${sname} -z exits with EXIT_CODE_INVALID_ARGS (3)"
    done

    # run-cd-deploy.sh missing --config / empty --config / --dry-run
    local cd_script="${REPO_ROOT}/.agents/scripts/run-cd-deploy.sh"
    code=0
    output="$(CD_CONFIG="" "${cd_script}" 2>&1)" || code=$?
    assert_equals "3" "${code}" "run-cd-deploy.sh without --config exits with EXIT_CODE_INVALID_ARGS (3)"
    assert_match "required" "${output}" "run-cd-deploy.sh reports missing config path"

    code=0
    output="$("${cd_script}" --config 2>&1)" || code=$?
    assert_equals "3" "${code}" "run-cd-deploy.sh --config without arg exits with EXIT_CODE_INVALID_ARGS (3)"

    local dummy_key_created=false
    if [[ ! -f "${HOME}/.ssh/id_ed25519.pub" ]]; then
        mkdir -p "${HOME}/.ssh"
        chmod 700 "${HOME}/.ssh"
        echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${HOME}/.ssh/id_ed25519.pub"
        chmod 644 "${HOME}/.ssh/id_ed25519.pub"
        dummy_key_created=true
    fi

    code=0
    output="$("${cd_script}" --config "${REPO_ROOT}/config/server.conf.example" --dry-run 2>&1)" || code=$?
    assert_equals "0" "${code}" "run-cd-deploy.sh --dry-run exits with code 0"
    assert_match "DRY-RUN" "${output}" "run-cd-deploy.sh --dry-run outputs dry-run preview"

    # verify-live-server.sh missing --config / --config without arg / --dry-run
    local live_script="${REPO_ROOT}/.agents/scripts/verify-live-server.sh"
    code=0
    output="$(CD_CONFIG="" "${live_script}" 2>&1)" || code=$?
    assert_equals "3" "${code}" "verify-live-server.sh without --config exits with EXIT_CODE_INVALID_ARGS (3)"

    code=0
    output="$("${live_script}" --config 2>&1)" || code=$?
    assert_equals "3" "${code}" "verify-live-server.sh --config without arg exits with EXIT_CODE_INVALID_ARGS (3)"

    code=0
    output="$("${live_script}" --config "${REPO_ROOT}/config/server.conf.example" --dry-run 2>&1)" || code=$?
    assert_equals "0" "${code}" "verify-live-server.sh --dry-run exits with code 0"
    assert_match "Probe .*22 -> expect NO SSH- banner" "${output}" "verify-live-server.sh --dry-run previews port 22 probe"
    assert_match "SSH_ALLOW_TCP_FORWARDING=no" "${output}" "verify-live-server.sh --dry-run previews TCP forwarding probe"
    assert_match "deploy\.sh --config .* --verify" "${output}" "verify-live-server.sh --dry-run previews on-host verify"

    local local_fwd_conf
    local_fwd_conf="$(mktemp /tmp/live-dry-run.XXXXXX)"
    sed 's|^SSH_ALLOW_TCP_FORWARDING=.*|SSH_ALLOW_TCP_FORWARDING="local"|' \
        "${REPO_ROOT}/config/server.conf.example" > "${local_fwd_conf}"
    code=0
    output="$("${live_script}" --config "${local_fwd_conf}" --dry-run 2>&1)" || code=$?
    rm -f "${local_fwd_conf}"
    assert_equals "0" "${code}" "verify-live-server.sh --dry-run with SSH_ALLOW_TCP_FORWARDING=local exits 0"
    assert_match "Expect local \(-L\) forwarding ALLOWED and reverse \(-R\) forwarding REJECTED" "${output}" \
        "verify-live-server.sh --dry-run previews local forwarding allowed and reverse rejected"

    if [[ "${dummy_key_created}" == true ]]; then
        rm -f "${HOME}/.ssh/id_ed25519.pub"
    fi
}

test_rollback_path_validation() {
    echo "=== Running WP-09 --rollback Path Validation Tests ==="
    local bad_path
    local code output
    local bt_path
    bt_path="/var/backups/$(printf '\140')id$(printf '\140')"
    # shellcheck disable=SC2016
    for bad_path in '/var/backups/x;id' '/var/backups/$(id)' "${bt_path}" '/var/backups/../etc' 'relative/backup'; do
        code=0
        output="$("${REPO_ROOT}/deploy.sh" --rollback "${bad_path}" 2>&1)" || code=$?
        assert_equals "${EXIT_ERR_ARGS}" "${code}" "deploy.sh --rollback rejects unsafe path '${bad_path}'"

        code=0
        output="$("${REPO_ROOT}/setup.sh" --rollback "${bad_path}" 2>&1)" || code=$?
        assert_equals "${EXIT_ERR_ARGS}" "${code}" "setup.sh --rollback rejects unsafe path '${bad_path}'"
    done

    # Valid paths with timestamp dots or spaces pass path validation (source lib/common.sh)
    local rc=0
    (
        # shellcheck source=lib/common.sh
        source "${REPO_ROOT}/lib/common.sh"
        validate_rollback_dir_path "/var/backups/hardening-20261231-120000.123" \
            && validate_rollback_dir_path "/var/backups/my backup 20261231.123"
    ) || rc=$?
    assert_equals "0" "${rc}" "validate_rollback_dir_path accepts valid timestamp and space paths"
}

main() {
    test_help_flags
    test_rollback_path_validation
    test_invalid_options
    test_missing_arguments
    test_phase_range_validation
    test_mutually_exclusive_flags
    test_valid_dry_run_flags
    test_agent_scripts_cli_flags

    echo ""
    echo "CLI Flags Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    if ((TEST_FAILED > 0)); then
        exit 1
    fi
}

main "$@"
