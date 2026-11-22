#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-magic-numbers.sh
# Purpose: Audit codebase and documentation for magic numbers and hardcoded
#          environment-specific operational values (IPs, accounts, ports).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
VIOLATIONS_FOUND=0

log_info "Auditing repository for magic numbers and hardcoded operational values..."

# 1. Audit bash source files (excluding lib/constants.sh)
TARGET_FILES=(
    "${REPO_ROOT}/deploy.sh"
    "${REPO_ROOT}/setup.sh"
    "${REPO_ROOT}/lib/common.sh"
    "${REPO_ROOT}/lib/detect_os.sh"
    "${REPO_ROOT}/lib/phase1_iam.sh"
    "${REPO_ROOT}/lib/phase2_ssh.sh"
    "${REPO_ROOT}/lib/phase3_perimeter.sh"
    "${REPO_ROOT}/lib/phase4_kernel.sh"
    "${REPO_ROOT}/lib/phase5_doh_nginx.sh"
    "${REPO_ROOT}/lib/phase6_audit.sh"
    "${REPO_ROOT}/lib/verify.sh"
)

# Scan for un-parameterized raw ports in network commands
check_raw_ports() {
    local file="$1"
    local rel_file="${file#"${REPO_ROOT}/"}"
    
    # Grep for raw port numbers in network commands, excluding report strings, openssl rsa keys, constants, comments
    local matches
    matches="$(grep -nE '(\-p\s+[0-9]{2,5}|:[0-9]{2,5}\b)' "${file}" | \
        grep -vE '(#|PORT_|PORT=|DEFAULT_|LOOPBACK_|127\.|::1|constants\.sh|printf|report_result|rsa:|echo|log_)' || true)"
    if [[ -n "${matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            if echo "${line}" | grep -qE '\$\{?PORT_|\$\{?TARGET_SSH_PORT|\$\{?NGINX_BACKEND_PORT'; then
                continue
            fi
            if echo "${line}" | grep -qE '2>&1|>&2|/dev/null'; then
                continue
            fi
            log_warn "Potential raw port literal in ${rel_file}:${line}"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        done <<< "${matches}"
    fi
}

# Scan for hardcoded non-loopback IP addresses outside of comments
check_hardcoded_ips() {
    local file="$1"
    local rel_file="${file#"${REPO_ROOT}/"}"

    local matches
    # Search for IPv4 patterns, ignoring 127.0.0.0/8 loopback, 0.0.0.0, netmasks, cloud metadata, and variable names
    matches="$(grep -nE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "${file}" | \
        grep -vE '(#|127\.[0-9]+\.[0-9]+\.[0-9]+|0\.0\.0\.0|255\.255\.255|169\.254\.169\.254|TEST_EXTERNAL_DNS_IP|DEFAULT_TEST_EXTERNAL_DNS_IP)' || true)"
    if [[ -n "${matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            log_warn "Hardcoded IP literal found in ${rel_file}:${line}"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        done <<< "${matches}"
    fi
}

# Scan for hardcoded administrative username literals in code logic
check_hardcoded_users() {
    local file="$1"
    local rel_file="${file#"${REPO_ROOT}/"}"

    # Target admin user should only be referenced via ${TARGET_ADMIN_USER} or ${INITIAL_USER}
    local matches
    matches="$(grep -nE '\b(useradd|usermod|chown)\s+(secadmin|admin-sec)\b' "${file}" || true)"
    if [[ -n "${matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            log_warn "Hardcoded username literal found in ${rel_file}:${line}"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        done <<< "${matches}"
    fi
}

for f in "${TARGET_FILES[@]}"; do
    if [[ -f "${f}" ]]; then
        check_raw_ports "${f}"
        check_hardcoded_ips "${f}"
        check_hardcoded_users "${f}"
    fi
done

# 2. Audit Documentation for zero-magic-numbers and .conf usage
for doc in "${REPO_ROOT}/README.md" "${REPO_ROOT}/README_RU.md"; do
    if [[ -f "${doc}" ]]; then
        if ! grep -qi "server.conf" "${doc}"; then
            log_warn "Documentation ${doc#"${REPO_ROOT}/"} does not reference configuration via server.conf!"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        fi
        if ! grep -qi "Zero Magic Numbers" "${doc}" && ! grep -qi "магическ" "${doc}"; then
            log_warn "Documentation ${doc#"${REPO_ROOT}/"} does not emphasize Zero Magic Numbers policy!"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        fi
    fi
done

if [[ "${VIOLATIONS_FOUND}" -eq 0 ]]; then
    log_success "Zero Magic Numbers & Operational Literals Audit PASSED cleanly!"
    exit "${EXIT_CODE_SUCCESS}"
else
    log_error "Audit completed with ${VIOLATIONS_FOUND} potential violation(s)."
    exit "${EXIT_CODE_ERROR}"
fi
