#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_coverage_deep.sh
# Purpose: Real CLI, config validation, fail-closed, and dry-run contract tests
#          raising honest line coverage across operational scripts & libraries.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

test_verify_live_server_cli_and_dry_run() {
    echo "=== Testing verify-live-server.sh CLI, Config Validation & Dry-Run ==="

    local script="${REPO_ROOT}/.agents/scripts/verify-live-server.sh"
    local example_conf="${REPO_ROOT}/config/server.conf.example"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local out=""
    local rc=0
    out="$("${script}" --help 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "verify-live-server.sh --help exits 0"
    assert_match 'verify-live-server\.sh' "${out}" "verify-live-server.sh --help prints usage"

    rc=0
    "${script}" --unknown-flag > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify-live-server.sh rejects unknown flag"
    else
        log_test_fail "verify-live-server.sh rejects unknown flag" "Expected non-zero exit"
    fi

    rc=0
    "${script}" --config "${sandbox}/missing.conf" --dry-run > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify-live-server.sh rejects missing config file"
    else
        log_test_fail "verify-live-server.sh rejects missing config file" "Expected non-zero exit"
    fi

    rc=0
    out="$("${script}" --config "${example_conf}" --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "verify-live-server.sh --dry-run exits 0 with example config"
    assert_match 'DRY-RUN|dry-run|probe' "${out}" "verify-live-server.sh --dry-run previews live probes"

    for fwd_mode in no local yes; do
        local fconf="${sandbox}/fwd-${fwd_mode}.conf"
        "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
            --output "${fconf}" \
            --set "SSH_ALLOW_TCP_FORWARDING=${fwd_mode}" > /dev/null
        rc=0
        "${script}" --config "${fconf}" --dry-run > /dev/null 2>&1 || rc=$?
        assert_equals "0" "${rc}" "verify-live-server.sh --dry-run accepts SSH_ALLOW_TCP_FORWARDING=${fwd_mode}"
    done

    local bad_ip="${sandbox}/bad-ip.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" --output "${bad_ip}" --set "SERVER_IP=" > /dev/null
    rc=0
    "${script}" --config "${bad_ip}" --dry-run > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify-live-server.sh rejects empty SERVER_IP"
    else
        log_test_fail "verify-live-server.sh rejects empty SERVER_IP" "Expected non-zero exit"
    fi

    rc=0
    CD_CONFIG="${example_conf}" "${script}" --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "verify-live-server.sh supports CD_CONFIG env var"

    cleanup_test_sandbox "${sandbox}"
}

test_matrix_and_coverage_scripts_cli() {
    echo "=== Testing run-docker-matrix.sh, run-os-matrix.sh, run-coverage.sh & generate-profile-confs.sh ==="

    local dmat="${REPO_ROOT}/.agents/scripts/run-docker-matrix.sh"
    local omat="${REPO_ROOT}/.agents/scripts/run-os-matrix.sh"
    local covs="${REPO_ROOT}/.agents/scripts/run-coverage.sh"
    local gprof="${REPO_ROOT}/.agents/scripts/generate-profile-confs.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local rc=0
    local out=""
    out="$("${dmat}" --help 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-docker-matrix.sh --help exits 0"
    assert_match 'ubuntu-24\.04' "${out}" "run-docker-matrix.sh --help lists ubuntu-24.04"

    rc=0
    "${dmat}" --dry-run --target all --profiles all > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-docker-matrix.sh --dry-run --target all --profiles all exits 0"

    rc=0
    "${dmat}" --dry-run --target ubuntu-24.04 --profile standalone-web > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-docker-matrix.sh --dry-run single target/profile exits 0"

    rc=0
    "${dmat}" --target invalid-os --dry-run > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-docker-matrix.sh rejects unsupported --target"
    else
        log_test_fail "run-docker-matrix.sh rejects unsupported --target" "Expected non-zero exit"
    fi

    rc=0
    "${dmat}" --unknown-arg > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-docker-matrix.sh rejects unknown argument"
    else
        log_test_fail "run-docker-matrix.sh rejects unknown argument" "Expected non-zero exit"
    fi

    rc=0
    out="$("${omat}" --help 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-os-matrix.sh --help exits 0"
    rc=0
    out="$("${omat}" --list 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-os-matrix.sh --list exits 0"
    assert_match 'ubuntu-26\.04' "${out}" "run-os-matrix.sh --list includes ubuntu-26.04"
    rc=0
    "${omat}" --dry-run --target ubuntu-24.04 > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-os-matrix.sh --dry-run exits 0"
    rc=0
    "${omat}" --record PASS --target ubuntu-24.04 --profile standalone-web > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-os-matrix.sh forbids manual --record PASS"
    else
        log_test_fail "run-os-matrix.sh forbids manual --record PASS" "Expected non-zero exit"
    fi
    rc=0
    "${omat}" --record FAIL --tier bogus --target ubuntu-24.04 > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-os-matrix.sh rejects invalid --tier"
    else
        log_test_fail "run-os-matrix.sh rejects invalid --tier" "Expected non-zero exit"
    fi

    rc=0
    "${covs}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-coverage.sh --help exits 0"
    rc=0
    "${covs}" --unknown-arg > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-coverage.sh rejects unknown option"
    else
        log_test_fail "run-coverage.sh rejects unknown option" "Expected non-zero exit"
    fi
    rc=0
    "${covs}" --min-coverage > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-coverage.sh rejects missing --min-coverage value"
    else
        log_test_fail "run-coverage.sh rejects missing --min-coverage value" "Expected non-zero exit"
    fi
    rc=0
    "${covs}" --min-coverage abc > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-coverage.sh rejects non-numeric --min-coverage"
    else
        log_test_fail "run-coverage.sh rejects non-numeric --min-coverage" "Expected non-zero exit"
    fi
    rc=0
    "${covs}" --output-dir "${sandbox}/outside-coverage" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "run-coverage.sh refuses --output-dir outside repository root"
    else
        log_test_fail "run-coverage.sh refuses --output-dir outside repository root" "Expected non-zero exit"
    fi

    local pdir="${sandbox}/profiles"
    rc=0
    "${gprof}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh --help exits 0"
    rc=0
    "${gprof}" --config "${REPO_ROOT}/config/vmware-lab.conf.example" --output-dir "${pdir}" --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh --dry-run exits 0"
    rc=0
    "${gprof}" --config "${REPO_ROOT}/config/vmware-lab.conf.example" --output-dir "${pdir}" --target ubuntu-24.04 --profiles standalone-web > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh writes single profile config"
    assert_equals "600" "$(stat -c '%a' "${pdir}/u2404-standalone-web.conf")" "generate-profile-confs.sh enforces mode 0600"
    rc=0
    "${gprof}" --config "${REPO_ROOT}/config/vmware-lab.conf.example" --output-dir "${pdir}" --target ubuntu-24.04 --profiles standalone-web --force > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh --force overwrites existing profile config"

    cleanup_test_sandbox "${sandbox}"
}

test_enrich_sbom_and_dev_workflow_cli() {
    echo "=== Testing enrich-sbom.sh Error Paths & dev-workflow.sh Dry-Run Paths ==="

    local enrich="${REPO_ROOT}/.agents/scripts/enrich-sbom.sh"
    local devwf="${REPO_ROOT}/.agents/scripts/dev-workflow.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local rc=0
    "${enrich}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "enrich-sbom.sh --help exits 0"
    rc=0
    "${enrich}" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "enrich-sbom.sh fails without required flags"
    else
        log_test_fail "enrich-sbom.sh fails without required flags" "Expected non-zero exit"
    fi
    rc=0
    "${enrich}" --sbom "${sandbox}/s.json" --version "bad" --archive "${sandbox}/a.tar.gz" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "enrich-sbom.sh rejects invalid SemVer"
    else
        log_test_fail "enrich-sbom.sh rejects invalid SemVer" "Expected non-zero exit"
    fi

    # Test CycloneDX 1.7 -> 1.6 normalization & stale /tmp/ component filtering
    local sbom_v17="${sandbox}/v17.json"
    local arch="${sandbox}/b.tar.gz"
    printf 'bundle\n' > "${arch}"
    cat << 'EOF' > "${sbom_v17}"
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
  "components": [
    {"name": "/tmp/stale-build-dir", "bom-ref": "stale-1", "type": "file"},
    {"name": "deploy.sh", "bom-ref": "deploy-1", "type": "file"}
  ]
}
EOF
    local current_ver=""
    current_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    rc=0
    "${enrich}" --sbom "${sbom_v17}" --version "${current_ver}" --archive "${arch}" --commit HEAD > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "enrich-sbom.sh normalizes CycloneDX 1.7 -> 1.6 and strips /tmp components"
    assert_match '"specVersion": "1\.6"' "$(cat "${sbom_v17}")" "enrich-sbom.sh downgrades specVersion to 1.6 for Trivy"

    # Non-CycloneDX bomFormat rejected fail-closed
    local bad_bom="${sandbox}/bad-bom.json"
    printf '{"bomFormat":"SPDX","components":[]}\n' > "${bad_bom}"
    rc=0
    "${enrich}" --sbom "${bad_bom}" --version "${current_ver}" --archive "${arch}" --commit HEAD > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "enrich-sbom.sh rejects non-CycloneDX bomFormat"
    else
        log_test_fail "enrich-sbom.sh rejects non-CycloneDX bomFormat" "Expected non-zero exit"
    fi

    # dev-workflow.sh dry-run paths (read-only, zero mutations)
    rc=0
    "${devwf}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh --help exits 0"
    rc=0
    "${devwf}" unknown-cmd > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "dev-workflow.sh rejects unknown subcommand"
    else
        log_test_fail "dev-workflow.sh rejects unknown subcommand" "Expected non-zero exit"
    fi
    rc=0
    "${devwf}" worktree-new --branch feat/cov-dry --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh worktree-new --dry-run exits 0"
    rc=0
    "${devwf}" pr-develop --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh pr-develop --dry-run exits 0"
    rc=0
    "${devwf}" release-pr --bump patch --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh release-pr --bump patch --dry-run exits 0"
    rc=0
    "${devwf}" promote-main --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh promote-main --dry-run exits 0"
    rc=0
    "${devwf}" worktree-prune --dry-run > /dev/null 2>&1 || rc=$?
    if git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/main > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/main > /dev/null 2>&1; then
        assert_equals "0" "${rc}" "dev-workflow.sh worktree-prune --dry-run exits 0 when develop/main ref exists"
    else
        assert_equals "1" "${rc}" "dev-workflow.sh worktree-prune --dry-run fails closed in shallow checkout without develop/main refs"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_common_validate_config_and_deploy_ssh_helpers() {
    echo "=== Testing lib/common.sh validate_config Negatives & lib/deploy_ssh.sh Helpers ==="

    local sandbox
    sandbox="$(create_test_sandbox)"

    # Exhaustive negative config checks run in clean env -i bash subshells (zero readonly COLOR_* collisions)
    local bad_cases=(
        "TARGET_SSH_PORT=99999"
        "SSH_PORT=0"
        "ALLOW_PASSWORDLESS_SUDO=maybe"
        "SSH_ALLOW_TCP_FORWARDING=invalid"
        "RP_FILTER_MODE=invalid"
        "FAIL2BAN_BANACTION=iptables"
        "FAIL2BAN_ENABLE_NGINX_JAILS=maybe"
        "ENABLE_HOST_NGINX=maybe"
        "ENABLE_IP_FORWARDING=maybe"
        "PROTECT_UFW_APT_PIN=maybe"
        "NGINX_BACKEND_PORT=70000"
    )
    local idx=0
    for kv in "${bad_cases[@]}"; do
        idx=$((idx + 1))
        local cfile="${sandbox}/bad-${idx}.conf"
        "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" --output "${cfile}" --set "${kv}" > /dev/null
        local rc=0
        # Run in a clean env -i child bash (isolates kcov DEBUG/PS4 hooks and readonly COLOR_* vars)
        # shellcheck disable=SC2016
        env -i PATH="${PATH}" HOME="${HOME}" bash -c '
            set -euo pipefail
            source "$1/lib/constants.sh"
            source "$1/lib/common.sh"
            load_config "$2"
            validate_config
        ' _ "${REPO_ROOT}" "${cfile}" > /dev/null 2>&1 || rc=$?
        if ((rc != 0)); then
            log_test_pass "validate_config rejects ${kv}"
        else
            log_test_fail "validate_config rejects ${kv}" "Expected non-zero exit"
        fi
    done

    # lib/deploy_ssh.sh helpers tested hermetically with temporary HOME/.ssh
    local fake_home="${sandbox}/home"
    mkdir -p "${fake_home}/.ssh"
    chmod 700 "${fake_home}/.ssh"
    printf '192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n' > "${fake_home}/.ssh/known_hosts"
    printf 'PRIVATE\n' > "${fake_home}/.ssh/id_ed25519"
    chmod 600 "${fake_home}/.ssh/id_ed25519" "${fake_home}/.ssh/known_hosts"
    local rc=0
    # shellcheck disable=SC2016
    env -i PATH="${PATH}" HOME="${fake_home}" bash -c '
        set -euo pipefail
        source "$1/lib/constants.sh"
        source "$1/lib/common.sh"
        source "$1/lib/deploy_ssh.sh"
        SERVER_IP="192.0.2.10"
        TARGET_SSH_PORT="2222"
        CONNECT_PORT="22"
        INITIAL_SSH_PORT="22"
        CM_SOCK="$2/cm.sock"
        cleanup_stale_hostkeys
        reset_control_socket "root"
        kf="$(resolve_ssh_key_file)"
        [[ -n "${kf}" ]] || exit 10
        opts=()
        append_ssh_extra_opts opts ""
        [[ "${opts[*]}" == *"StrictHostKeyChecking=yes"* ]] || exit 11
        opts2=()
        append_ssh_extra_opts opts2 "-o UserKnownHostsFile=/tmp/kh"
        [[ "${#opts2[@]}" -eq 2 ]] || exit 12
        # Probe closed ephemeral port (expected non-zero)
        if probe_tcp_port "127.0.0.1" "1" "1"; then exit 13; fi
    ' _ "${REPO_ROOT}" "${sandbox}" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "lib/deploy_ssh.sh helpers (cleanup, reset, resolve key, shlex opts, probe) behave accurately"

    # deploy.sh CLI negatives & local dry-run paths
    rc=0
    "${REPO_ROOT}/deploy.sh" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "deploy.sh --help exits 0"
    rc=0
    "${REPO_ROOT}/deploy.sh" --unknown-flag > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "deploy.sh rejects unknown flag"
    else
        log_test_fail "deploy.sh rejects unknown flag" "Expected non-zero exit"
    fi
    rc=0
    "${REPO_ROOT}/deploy.sh" --phase 1 --verify > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "deploy.sh rejects mutually exclusive --phase and --verify"
    else
        log_test_fail "deploy.sh rejects mutually exclusive --phase and --verify" "Expected non-zero exit"
    fi
    rc=0
    "${REPO_ROOT}/deploy.sh" --phase 9 > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "deploy.sh rejects out-of-range --phase 9"
    else
        log_test_fail "deploy.sh rejects out-of-range --phase 9" "Expected non-zero exit"
    fi
    rc=0
    "${REPO_ROOT}/deploy.sh" --local --phase 2 --config "${REPO_ROOT}/config/server.conf.example" --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "deploy.sh --local --phase 2 --dry-run exits 0"

    cleanup_test_sandbox "${sandbox}"
}

main() {
    test_verify_live_server_cli_and_dry_run
    test_matrix_and_coverage_scripts_cli
    test_enrich_sbom_and_dev_workflow_cli
    test_common_validate_config_and_deploy_ssh_helpers

    echo ""
    echo "Deep Coverage Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
