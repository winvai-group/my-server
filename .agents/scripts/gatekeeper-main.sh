#!/bin/bash
# ==============================================================================
# .agents/scripts/gatekeeper-main.sh
# Purpose: Strict dual-tier multi-profile verification gatekeeper protecting
#          branch 'main'. Blocked until all Ubuntu LTS targets (24.04 & 26.04)
#          x all 4 required profiles (8 runs) pass docker_smoke AND real_host_e2e
#          (with verify_reboot=true & verify_live=true) for active code_tree_hash.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${SCRIPT_DIR}/lib/os_matrix_def.sh"

REPO_ROOT="$(get_repo_root)"
TARGET_BRANCH=""
COMMIT_SHA=""
PROFILES_MANIFEST="$(get_matrix_profiles_file)"
SHOW_SUMMARY_ONLY=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -b, --branch <name>             Target branch to check (default: current branch)
  -c, --commit <sha>              Specific commit SHA to reference (default: HEAD)
      --repo-root <dir>           Override repository root for trusted worktree checks
      --profiles-manifest <path>  Path to matrix-profiles.json (default: .agents/knowledge/matrix-profiles.json)
  -s, --summary                   Display Ubuntu LTS x 4-profile matrix state without blocking
  -h, --help                      Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -b | --branch)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            TARGET_BRANCH="$2"
            shift 2
            ;;
        -c | --commit)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            COMMIT_SHA="$2"
            shift 2
            ;;
        --repo-root)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            REPO_ROOT="$2"
            shift 2
            ;;
        --profiles-manifest)
            if [[ $# -lt 2 ]]; then
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            PROFILES_MANIFEST="$2"
            shift 2
            ;;
        -s | --summary)
            SHOW_SUMMARY_ONLY=true
            shift 1
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown argument: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

init_matrix_state_if_missing

if [[ -z "${TARGET_BRANCH}" ]]; then
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
        TARGET_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "unknown")"
    else
        TARGET_BRANCH="unknown"
    fi
fi

if [[ -z "${COMMIT_SHA}" ]]; then
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
        COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "")"
    fi
fi

STATE_FILE="$(get_matrix_state_file)"
if [[ -n "${COMMIT_SHA}" && "${COMMIT_SHA}" != "working-tree" ]]; then
    if ! git -C "${REPO_ROOT}" cat-file -e "${COMMIT_SHA}^{commit}" > /dev/null 2>&1; then
        log_fatal "Cannot resolve commit '${COMMIT_SHA}' for gatekeeper check (fail-closed)."
    fi
    CURRENT_TREE_HASH="$(compute_code_tree_hash "${REPO_ROOT}" "${COMMIT_SHA}")"
else
    CURRENT_TREE_HASH="$(compute_code_tree_hash "${REPO_ROOT}")"
fi

USE_COLOR="0"
if [[ -t 1 && "${TERM:-}" != "dumb" ]]; then
    USE_COLOR="1"
fi

display_summary() {
    echo ""
    echo "================================================================================"
    echo "      UBUNTU LTS (2-OS x 4-PROFILE) DUAL-TIER MATRIX STATUS (DOCKER + VMWARE)   "
    echo "================================================================================"
    python3 - "${STATE_FILE}" "${PROFILES_MANIFEST}" "${CURRENT_TREE_HASH}" "${USE_COLOR}" << 'PYEOF'
import json
import os
import sys

state_file, manifest_path, current_tree_hash, use_color_flag = sys.argv[1:5]
use_color = use_color_flag == "1"
with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

required_profiles = ["standalone-web", "colocated-containers", "vpn-gateway", "vpn-nftables"]
if os.path.isfile(manifest_path):
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            required_profiles = json.load(mf).get("required_profiles", required_profiles)
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARN: Failed to read manifest '{manifest_path}': {exc}\n")

print(f"Schema Version    : {data.get('schema_version', 1)}")
print(f"Last State Update : {data.get('last_updated', 'unknown')}")
print(f"Recorded Commit   : {data.get('commit_sha', 'none')}")
hash_prefix_len = 16
print(f"Active Tree Hash  : {current_tree_hash[:hash_prefix_len]}...")
print("")
print(f"{'Target OS':<13} | {'Profile':<20} | {'Docker':<8} | {'VMware':<8} | {'Rbt':<4} | {'Live':<4} | {'Hash Match'}")
print("-" * 85)

def color_status(s):
    if not use_color:
        return f"{s:<8}"
    if s == "PASS":
        return f"\033[0;32m{s:<8}\033[0m"
    if s == "FAIL":
        return f"\033[0;31m{s:<8}\033[0m"
    return f"\033[0;33m{s:<8}\033[0m"

for name, info in data.get("targets", {}).items():
    d_profiles = info.get("docker_smoke", {}).get("profiles")
    r_profiles = info.get("real_host_e2e", {}).get("profiles")
    for pid in required_profiles:
        d_info = d_profiles.get(pid, {}) if isinstance(d_profiles, dict) else {}
        r_info = r_profiles.get(pid, {}) if isinstance(r_profiles, dict) else {}
        d_st = d_info.get("status", "MISSING" if not isinstance(d_profiles, dict) else "PENDING")
        r_st = r_info.get("status", "MISSING" if not isinstance(r_profiles, dict) else "PENDING")
        rbt = "OK" if r_info.get("verify_reboot") is True else "-"
        live = "OK" if r_info.get("verify_live") is True else "-"
        d_match = d_info.get("code_tree_hash", "") == current_tree_hash
        r_match = r_info.get("code_tree_hash", "") == current_tree_hash
        match_str = f"D:{'OK' if d_match else 'STALE'} V:{'OK' if r_match else 'STALE'}"
        print(f"{name:<13} | {pid:<20} | {color_status(d_st)} | {color_status(r_st)} | {rbt:<4} | {live:<4} | {match_str}")
print("=" * 85)
PYEOF
    echo ""
}

if [[ "${SHOW_SUMMARY_ONLY}" == true ]]; then
    display_summary
    exit "${EXIT_CODE_SUCCESS}"
fi

if [[ "${TARGET_BRANCH}" != "main" ]]; then
    log_info "Gatekeeper check: Branch '${TARGET_BRANCH}' is not 'main'. Main-gate enforcement bypassed."
    exit "${EXIT_CODE_SUCCESS}"
fi

log_info "Evaluating Main Gatekeeper invariant for branch 'main' (Commit: ${COMMIT_SHA:0:8})..."
display_summary

if verify_all_targets_passed "${COMMIT_SHA}" "${PROFILES_MANIFEST}" \
    && verify_matrix_state_signature "${STATE_FILE}" "${MATRIX_ATTESTATION_SIG:-${STATE_FILE}.asc}" "${MATRIX_ATTESTOR_PUBKEY:-}"; then
    log_success "MAIN BRANCH GATEWAY CLEARED! All Ubuntu LTS x 4 profiles (8/8) passed Docker + VMware E2E (reboot + live) with verified GPG matrix attestation."
    exit "${EXIT_CODE_SUCCESS}"
else
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD} [GATEKEEPER REJECTION] MAIN BRANCH UPDATE PROHIBITED!                          ${COLOR_RESET}"
    echo -e "${COLOR_RED} Mandate: 2 Ubuntu LTS x 4 profiles (8/8) must pass Docker & VMware (reboot+live)${COLOR_RESET}"
    echo -e "${COLOR_RED} Run: .agents/scripts/run-docker-matrix.sh --profiles all --record              ${COLOR_RESET}"
    echo -e "${COLOR_RED} Run: .agents/scripts/run-vmware-matrix.sh --reclone --profiles all             ${COLOR_RESET}"
    echo -e "${COLOR_RED}${COLOR_BOLD}================================================================================${COLOR_RESET}"
    exit "${EXIT_CODE_GATE_BLOCKED}"
fi
