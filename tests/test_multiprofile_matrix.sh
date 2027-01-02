#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_multiprofile_matrix.sh
# Purpose: Fail-closed unit & contract tests for the multi-profile verification
#          matrix (2 Ubuntu LTS x 4 profiles), manifest validator, schema v2
#          gatekeeper, dry-run orchestration, and generate-profile-confs.sh.
#          Uses strictly synthetic temp fixtures (never fabricates repo manifest).
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${REPO_ROOT}/.agents/scripts/lib/os_matrix_def.sh"

write_synthetic_manifest() {
    local dest="$1"
    python3 - "${dest}" << 'PYEOF'
import json
import sys

data = {
    "schema_version": 1,
    "required_profiles": [
        "standalone-web",
        "colocated-containers",
        "vpn-gateway",
        "vpn-nftables",
    ],
    "profiles": {
        "standalone-web": {
            "description": "Synthetic fixture profile standalone-web",
            "overrides": {
                "ENABLE_HOST_NGINX": "true",
                "ENABLE_IP_FORWARDING": "false",
                "SSH_ALLOW_TCP_FORWARDING": "no",
                "FAIL2BAN_BANACTION": "ufw",
            },
        },
        "colocated-containers": {
            "description": "Synthetic fixture profile colocated-containers",
            "overrides": {
                "ENABLE_HOST_NGINX": "false",
                "ENABLE_IP_FORWARDING": "true",
                "SSH_ALLOW_TCP_FORWARDING": "local",
                "PROTECT_UFW_APT_PIN": "true",
                "FAIL2BAN_ENABLE_NGINX_JAILS": "auto",
            },
        },
        "vpn-gateway": {
            "description": "Synthetic fixture profile vpn-gateway",
            "overrides": {
                "ENABLE_IP_FORWARDING": "true",
                "RP_FILTER_MODE": "loose",
                "FAIL2BAN_BANACTION": "ufw",
            },
        },
        "vpn-nftables": {
            "description": "Synthetic fixture profile vpn-nftables",
            "overrides": {
                "ENABLE_IP_FORWARDING": "true",
                "RP_FILTER_MODE": "loose",
                "FAIL2BAN_BANACTION": "nftables-multiport",
            },
        },
    },
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
}

test_manifest_validation_contracts() {
    echo "=== Testing matrix-profiles.json Strict Validator ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    local manifest="${sandbox}/matrix-profiles.json"
    local out=""
    local rc=0

    write_synthetic_manifest "${manifest}"

    rc=0
    out="$(validate_matrix_profiles_manifest "${manifest}" 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "Valid synthetic manifest passes strict validation"

    # Forbidden key -> fail-closed
    local bad_secret="${sandbox}/bad-secret.json"
    python3 - "${manifest}" "${bad_secret}" << 'PYEOF'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
d["profiles"]["standalone-web"]["overrides"]["INITIAL_PASSWORD"] = "nope"  # noqa: S105  # justified: synthetic test fixture verifying forbidden key rejection
json.dump(d, open(sys.argv[2], "w", encoding="utf-8"))
PYEOF
    rc=0
    out="$(validate_matrix_profiles_manifest "${bad_secret}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Manifest containing INITIAL_PASSWORD fails closed"
    assert_match "Forbidden secret/environment key" "${out}" "Validator reports forbidden key"

    # Unknown key -> fail-closed
    local bad_unknown="${sandbox}/bad-unknown.json"
    python3 - "${manifest}" "${bad_unknown}" << 'PYEOF'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
d["profiles"]["vpn-gateway"]["overrides"]["NOT_IN_TEMPLATE_KEY"] = "x"
json.dump(d, open(sys.argv[2], "w", encoding="utf-8"))
PYEOF
    rc=0
    out="$(validate_matrix_profiles_manifest "${bad_unknown}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Manifest containing unknown key fails closed"
    assert_match "Unknown configuration key" "${out}" "Validator reports unknown key"

    # Invalid enum value -> fail-closed
    local bad_enum="${sandbox}/bad-enum.json"
    python3 - "${manifest}" "${bad_enum}" << 'PYEOF'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
d["profiles"]["vpn-nftables"]["overrides"]["FAIL2BAN_BANACTION"] = "invalid-backend"
json.dump(d, open(sys.argv[2], "w", encoding="utf-8"))
PYEOF
    rc=0
    out="$(validate_matrix_profiles_manifest "${bad_enum}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Manifest with invalid FAIL2BAN_BANACTION fails closed"
    assert_match "Invalid value" "${out}" "Validator reports invalid enum value"

    # Removing a required profile -> fail-closed
    local bad_req="${sandbox}/bad-req.json"
    python3 - "${manifest}" "${bad_req}" << 'PYEOF'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
d["required_profiles"] = ["standalone-web", "colocated-containers", "vpn-gateway"]
json.dump(d, open(sys.argv[2], "w", encoding="utf-8"))
PYEOF
    rc=0
    out="$(validate_matrix_profiles_manifest "${bad_req}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Manifest dropping a required profile fails closed"

    # code_tree_hash changes when matrix-profiles.json changes
    local hash_repo="${sandbox}/hash-repo"
    mkdir -p "${hash_repo}/.agents/knowledge"
    echo "all:" > "${hash_repo}/Makefile"
    write_synthetic_manifest "${hash_repo}/.agents/knowledge/matrix-profiles.json"
    local h1 h2
    h1="$(compute_code_tree_hash "${hash_repo}")"
    python3 - "${hash_repo}/.agents/knowledge/matrix-profiles.json" << 'PYEOF'
import json
import sys
p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
d["profiles"]["standalone-web"]["overrides"]["RP_FILTER_MODE"] = "strict"
json.dump(d, open(p, "w", encoding="utf-8"))
PYEOF
    h2="$(compute_code_tree_hash "${hash_repo}")"
    if [[ "${h1}" != "${h2}" ]]; then
        log_test_pass "compute_code_tree_hash changes when matrix-profiles.json changes"
    else
        log_test_fail "compute_code_tree_hash changes when matrix-profiles.json changes" "Hash stayed identical"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_schema_v2_gatekeeper_and_runners() {
    echo "=== Testing Schema v2 Gatekeeper, Dry-Run Runners & --no-reset Guard ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    local manifest="${sandbox}/matrix-profiles.json"
    local tmp_repo="${sandbox}/repo"
    mkdir -p "${tmp_repo}/.agents/knowledge" "${tmp_repo}/config"
    cp "${REPO_ROOT}/config/server.conf.example" "${tmp_repo}/config/server.conf.example"
    write_synthetic_manifest "${manifest}"

    git -C "${tmp_repo}" init -b develop > /dev/null 2>&1
    git -C "${tmp_repo}" config user.name "Test Runner"
    git -C "${tmp_repo}" config user.email "test@example.invalid"
    git -C "${tmp_repo}" config commit.gpgSign false
    echo "all:" > "${tmp_repo}/Makefile"
    cp "${manifest}" "${tmp_repo}/.agents/knowledge/matrix-profiles.json"
    git -C "${tmp_repo}" add Makefile .agents/knowledge/matrix-profiles.json
    git -C "${tmp_repo}" commit -m "init" > /dev/null 2>&1
    local head_sha
    head_sha="$(git -C "${tmp_repo}" rev-parse HEAD)"

    local tmp_state="${sandbox}/state.json"
    get_repo_root() { echo "${tmp_repo}"; }
    get_matrix_state_file() { echo "${tmp_state}"; }

    # Legacy schema v1 state lacking 'profiles' must be rejected as MISSING_PROFILES
    local now_utc
    now_utc="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    cat << EOF > "${tmp_state}"
{
  "last_updated": "${now_utc}",
  "commit_sha": "${head_sha}",
  "code_tree_hash": "$(compute_code_tree_hash "${tmp_repo}" "${head_sha}")",
  "targets": {
    "ubuntu-24.04": {
      "docker_smoke": { "tested": true, "status": "PASS", "attested_by": "docker-runner" },
      "real_host_e2e": { "tested": true, "status": "PASS", "attested_by": "vmware-runner" }
    },
    "ubuntu-26.04": {
      "docker_smoke": { "tested": true, "status": "PASS", "attested_by": "docker-runner" },
      "real_host_e2e": { "tested": true, "status": "PASS", "attested_by": "vmware-runner" }
    }
  }
}
EOF
    local rc=0
    local out=""
    out="$(verify_all_targets_passed "${head_sha}" "${manifest}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper rejects legacy schema v1 state lacking profiles"
    assert_match "MISSING_PROFILES" "${out}" "Gatekeeper reports MISSING_PROFILES on legacy v1 state"

    # Fresh schema v2 state: populate all 8 docker_smoke + 8 real_host_e2e PASS with reboot+live=true
    rm -f "${tmp_state}"
    init_matrix_state_if_missing
    local os_id pid
    for os_id in ubuntu-24.04 ubuntu-26.04; do
        for pid in standalone-web colocated-containers vpn-gateway vpn-nftables; do
            update_os_profile_status "${os_id}" "${pid}" "PASS" "${head_sha}" "ok" "docker" "docker-runner" "false" "false" "${manifest}"
            update_os_profile_status "${os_id}" "${pid}" "PASS" "${head_sha}" "ok" "real" "vmware-runner" "true" "true" "${manifest}"
        done
    done
    rc=0
    out="$(verify_all_targets_passed "${head_sha}" "${manifest}" 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "Gatekeeper clears when all 8/8 docker and 8/8 vmware (reboot+live) PASS"
    assert_match "DOCKER_SMOKE           : 8/8" "${out}" "Gatekeeper prints DOCKER_SMOKE 8/8"
    assert_match "REAL_HOST_E2E          : 8/8" "${out}" "Gatekeeper prints REAL_HOST_E2E 8/8"

    # Missing verify_reboot on 1 profile -> blocked
    update_os_profile_status "ubuntu-26.04" "vpn-nftables" "PASS" "${head_sha}" "no reboot" "real" "vmware-runner" "false" "true" "${manifest}"
    rc=0
    out="$(verify_all_targets_passed "${head_sha}" "${manifest}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper blocks when verify_reboot is false on 1 profile"
    assert_match "MISSING_VERIFY_FLAGS" "${out}" "Gatekeeper reports MISSING_VERIFY_FLAGS"

    # Restore verify_reboot, mark 1 profile PENDING -> blocked (7/8)
    update_os_profile_status "ubuntu-26.04" "vpn-nftables" "PENDING" "${head_sha}" "pending" "real" "vmware-runner" "true" "true" "${manifest}"
    rc=0
    out="$(verify_all_targets_passed "${head_sha}" "${manifest}" 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "Gatekeeper blocks when 7/8 profiles pass and 1/8 is PENDING"
    assert_match "REAL_HOST_E2E          : 7/8" "${out}" "Gatekeeper counts 7/8 REAL_HOST_E2E"

    get_repo_root() { echo "${REPO_ROOT}"; }
    get_matrix_state_file() { echo "${REPO_ROOT}/.agents/knowledge/os-matrix-state.json"; }

    # run-vmware-matrix.sh --dry-run --profiles all emits all 8 (OS x Profile) runs
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --profiles-manifest "${manifest}" --profiles all --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --profiles all exits 0"
    local combo_count
    combo_count="$(grep -c "VMware Target: ubuntu-" <<< "${out}")"
    assert_equals "8" "${combo_count}" "run-vmware-matrix.sh --dry-run emits all 8 (2 OS x 4 profiles) runs"

    # --no-reset with >1 profile must fail closed
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh" --profiles-manifest "${manifest}" --no-reset --profiles standalone-web,colocated-containers --dry-run 2>&1)" || rc=$?
    assert_equals "1" "${rc}" "run-vmware-matrix.sh rejects --no-reset with >1 profile (fail-closed)"
    assert_match "forbidden with more than 1 profile" "${out}" "run-vmware-matrix.sh explains --no-reset guard"

    # run-docker-matrix.sh --dry-run --profiles all emits all 8 profile dry-runs
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/run-docker-matrix.sh" --profiles-manifest "${manifest}" --profiles all --dry-run 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "run-docker-matrix.sh --dry-run --profiles all exits 0"
    local docker_count
    docker_count="$(grep -c "profile='" <<< "${out}")"
    assert_equals "8" "${docker_count}" "run-docker-matrix.sh --dry-run emits all 8 (2 OS x 4 profiles) validations"

    cleanup_test_sandbox "${sandbox}"
}

test_generate_profile_confs() {
    echo "=== Testing generate-profile-confs.sh (0600, Fidelity, No Overwrite) ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    local manifest="${sandbox}/matrix-profiles.json"
    local out_dir="${sandbox}/profiles"
    local lab_conf="${REPO_ROOT}/config/vmware-lab.conf.example"
    write_synthetic_manifest "${manifest}"

    local rc=0
    local out=""
    out="$("${REPO_ROOT}/.agents/scripts/generate-profile-confs.sh" \
        --config "${lab_conf}" \
        --profiles-manifest "${manifest}" \
        --output-dir "${out_dir}" \
        --profiles all 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh exports all 8 profile conf files"

    local f_count
    f_count="$(find "${out_dir}" -maxdepth 1 -name '*.conf' | wc -l | tr -d ' ')"
    assert_equals "8" "${f_count}" "generate-profile-confs.sh creates 8 *.conf files"

    local sample="${out_dir}/u2404-vpn-nftables.conf"
    local perm
    perm="$(stat -c '%a' "${sample}")"
    assert_equals "600" "${perm}" "generate-profile-confs.sh enforces mode 0600"
    assert_match 'FAIL2BAN_BANACTION="nftables-multiport"' "$(< "${sample}")" "Exported profile contains manifest override"

    # Second run without --force must NOT overwrite existing custom edits
    echo "# custom-sentinel" >> "${sample}"
    rc=0
    out="$("${REPO_ROOT}/.agents/scripts/generate-profile-confs.sh" \
        --config "${lab_conf}" \
        --profiles-manifest "${manifest}" \
        --output-dir "${out_dir}" \
        --target ubuntu-24.04 \
        --profiles vpn-nftables 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "generate-profile-confs.sh skips existing file cleanly without --force"
    assert_match "Skipping existing file" "${out}" "generate-profile-confs.sh logs skip warning"
    if grep -q "custom-sentinel" "${sample}"; then
        log_test_pass "generate-profile-confs.sh preserves existing file without --force"
    else
        log_test_fail "generate-profile-confs.sh preserves existing file without --force" "File was overwritten!"
    fi

    cleanup_test_sandbox "${sandbox}"
}

main() {
    test_manifest_validation_contracts
    test_schema_v2_gatekeeper_and_runners
    test_generate_profile_confs

    echo ""
    echo "Multi-Profile Matrix Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
