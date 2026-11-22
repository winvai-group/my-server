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
}

main() {
    test_help_flags
    test_invalid_options
    test_missing_arguments
    test_phase_range_validation
    test_mutually_exclusive_flags
    test_valid_dry_run_flags

    echo ""
    echo "CLI Flags Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    if (( TEST_FAILED > 0 )); then
        exit 1
    fi
}

main "$@"
