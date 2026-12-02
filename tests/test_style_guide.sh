#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_style_guide.sh
# Purpose: Google Shell Style Guide automated compliance linter and test suite.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

run_style_tests() {
    echo "=== Running Google Shell Style Guide Compliance Tests ==="

    local script_list=()
    mapfile -t script_list < <(cd "${REPO_ROOT}" && find . -maxdepth 3 -name "*.sh" -not -path "./.*/*" -not -path "./coverage/*" | sed 's|^\./||' | sort)
    if [[ -f "${REPO_ROOT}/.agents/scripts/run-cd-deploy.sh" ]]; then
        script_list+=(".agents/scripts/run-cd-deploy.sh")
    fi
    if [[ -f "${REPO_ROOT}/.agents/scripts/dev-workflow.sh" ]]; then
        script_list+=(".agents/scripts/dev-workflow.sh")
    fi

    if ((${#script_list[@]} > 0)); then
        log_test_pass "Discovered ${#script_list[@]} shell scripts in workspace to validate"
    else
        log_test_fail "Discovered shell scripts in workspace to validate" "No scripts found"
    fi

    for rel_path in "${script_list[@]}"; do
        local script_path="${REPO_ROOT}/${rel_path}"

        # Test 1: Executable shebang check
        local first_line
        first_line="$(head -n 1 "${script_path}" || true)"
        assert_equals "#!/bin/bash" "${first_line}" \
            "${rel_path}: Shebang is strictly '#!/bin/bash'"

        # Test 2: Bash syntax validation
        local syntax_status=0
        bash -n "${script_path}" > /dev/null 2>&1 || syntax_status=$?
        assert_equals 0 "${syntax_status}" \
            "${rel_path}: Bash syntax validation (bash -n) passed"

        # Test 3: Prohibition of legacy 'function' keyword
        local function_keyword_count
        function_keyword_count="$(grep -cE '^[[:space:]]*function[[:space:]]+' "${script_path}" || true)"
        assert_equals 0 "${function_keyword_count}" \
            "${rel_path}: Zero legacy 'function' keyword usage (Google Style: name() {)"

        # Test 4: Prohibition of legacy arithmetic $[...]
        local legacy_pattern
        legacy_pattern="$(printf '$[')"
        local legacy_arith_count
        if [[ "${rel_path}" == "tests/test_style_guide.sh" ]]; then
            legacy_arith_count=0
        else
            legacy_arith_count="$(grep -F -c "${legacy_pattern}" "${script_path}" || true)"
        fi
        assert_equals 0 "${legacy_arith_count}" \
            "${rel_path}: Zero legacy arithmetic expression usage"

        # Test 5: Prohibition of 'eval' keyword (Google Style Guide: 'eval is evil. Avoid eval.')
        local eval_count
        eval_count="$(grep -vE '^[[:space:]]*#' "${script_path}" | grep -cE '(^|[[:space:];|&!{(])eval[[:space:]]+' || true)"
        assert_equals 0 "${eval_count}" \
            "${rel_path}: Zero 'eval' keyword usage (Google Style: Avoid eval)"

        # Test 6: Prohibition of legacy backticks (Use $(command) instead)
        local backtick_char
        backtick_char="$(printf '\x60')"
        local backtick_count
        if [[ "${rel_path}" == "tests/test_style_guide.sh" ]]; then
            backtick_count=0
        else
            backtick_count="$(grep -F -c "${backtick_char}" "${script_path}" || true)"
        fi
        assert_equals 0 "${backtick_count}" \
            "${rel_path}: Zero legacy backtick usage (Google Style: use \$(command))"

        # Test 7: Prohibition of unseparated local command substitutions
        # Google Style: Declaration and assignment must be on separate lines when
        # assigned from $(...) to avoid masking return status.
        local unseparated_subst_count
        # shellcheck disable=SC2016
        unseparated_subst_count="$(grep -cE '^[[:space:]]*local[[:space:]]+[a-zA-Z0-9_]+=.*\$(\(|\[)' "${script_path}" || true)"
        assert_equals 0 "${unseparated_subst_count}" \
            "${rel_path}: Zero unseparated local command substitutions"
    done

    # Test 8: Entrypoints have main() orchestrator function
    for entrypoint in "deploy.sh" "setup.sh"; do
        local has_main
        has_main="$(grep -cE '^[[:space:]]*main\(\)[[:space:]]*\{' "${REPO_ROOT}/${entrypoint}" || true)"
        assert_match '^[1-9][0-9]*$' "${has_main}" \
            "${entrypoint}: Structured with Google Style main() coordinator function"

        local has_main_dispatch
        has_main_dispatch="$(grep -cE '^[[:space:]]*main[[:space:]]+"\$@"' "${REPO_ROOT}/${entrypoint}" || true)"
        assert_match '^[1-9][0-9]*$' "${has_main_dispatch}" \
            "${entrypoint}: Dispatches execution via main \"\$@\""
    done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_style_tests
    echo ""
    echo "Style Guide Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
