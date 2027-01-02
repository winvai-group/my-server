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

REPO_ROOT="${AUDIT_MAGIC_REPO_ROOT:-$(get_repo_root)}"
VIOLATIONS_FOUND=0

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -h, --help    Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

log_info "Auditing repository for magic numbers and hardcoded operational values..."

# 1. Dynamic file discovery across git-tracked and untracked repository files (fail-closed)
git_files_out=""
if ! git_files_out="$(git -C "${REPO_ROOT}" ls-files --cached --others --exclude-standard)"; then
    log_fatal "git ls-files failed in '${REPO_ROOT}' (fail-closed audit abort)."
fi

mapfile -t ALL_TRACKED_FILES <<< "${git_files_out}"
if [[ "${#ALL_TRACKED_FILES[@]}" -eq 0 || -z "${ALL_TRACKED_FILES[0]:-}" ]]; then
    log_fatal "git ls-files returned zero files in '${REPO_ROOT}' (fail-closed audit abort)."
fi

# Match a regex strictly against the code portion (ignoring full-line '#' comments
# and trailing inline '#' comments outside quotes) while reporting 'lineno:code'.
# Never matches against the 'lineno:' prefix itself.
scan_code_without_comments() {
    local file="$1"
    local pattern="$2"
    python3 - "${file}" "${pattern}" << 'PYEOF'
import re
import sys

def strip_inline_comment(line):
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line

regex = re.compile(sys.argv[2])
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for idx, raw in enumerate(f, start=1):
        code = strip_inline_comment(raw.rstrip("\n"))
        if code.strip() and regex.search(code):
            print(f"{idx}:{code}")
PYEOF
}

# Scan for un-parameterized raw ports in network commands
check_raw_ports() {
    local file="$1"
    local rel_file="${file#"${REPO_ROOT}/"}"

    local matches
    matches="$(scan_code_without_comments "${file}" '(-p\s+[0-9]{2,5}|:[0-9]{2,5}\b)' \
        | grep -vE '(PORT_|PORT=|DEFAULT_|LOOPBACK_|127\.|::1|constants\.sh|printf|report_result|rsa:|echo|log_)' || true)"
    if [[ -n "${matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            if grep -qE '\$\{?PORT_|\$\{?TARGET_SSH_PORT|\$\{?NGINX_BACKEND_PORT' <<< "${line}"; then
                continue
            fi
            if grep -qE '2>&1|>&2|/dev/null' <<< "${line}"; then
                continue
            fi
            # Exclude container image tags and version specifiers (e.g., :24.04, :26.04)
            if grep -qE ':[0-9]{2,5}(\.[0-9]+|\-[a-zA-Z0-9]+)' <<< "${line}"; then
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
    # Search for IPv4 patterns on code portions (inline comments stripped),
    # ignoring loopback, wildcard, broadcast, cloud metadata, RFC 5737 test nets, DNS test IPs
    matches="$(scan_code_without_comments "${file}" '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' \
        | grep -vE '(127\.[0-9]+\.[0-9]+\.[0-9]+|0\.0\.0\.0|255\.255\.255|169\.254\.169\.254|TEST_EXTERNAL_DNS_IP|DEFAULT_TEST_EXTERNAL_DNS_IP|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|8\.8\.8\.8|9\.9\.9\.9|1\.1\.1\.1)' || true)"
    if [[ -n "${matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            # In tests, allow RFC 1918 test subnets
            if [[ "${rel_file}" =~ ^tests/ ]]; then
                if grep -qE '(192\.168\.[0-9]+\.[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+)' <<< "${line}"; then
                    continue
                fi
            fi
            log_warn "Hardcoded IP literal found in ${rel_file}:${line}"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        done <<< "${matches}"
    fi

    # IPv6 literal check (require '::' or 4+ hex groups to avoid bash slices like ${1:0:1};
    # exclude loopback ::1, unspecified ::, link-local fe80::, docs 2001:db8::)
    local v6_matches
    v6_matches="$(scan_code_without_comments "${file}" '\b([0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b' \
        | grep -viE '(::1\b|fe80:|2001:db8:|0:0:0:0:0:0:0:1|sha256:|urn:uuid:|([0-9]{2}:){2}[0-9]{2})' || true)"
    if [[ -n "${v6_matches}" ]]; then
        while IFS= read -r line; do
            [[ -z "${line}" ]] && continue
            log_warn "Hardcoded IPv6 literal found in ${rel_file}:${line}"
            VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
        done <<< "${v6_matches}"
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

for rel_path in "${ALL_TRACKED_FILES[@]}"; do
    abs_file="${REPO_ROOT}/${rel_path}"
    [[ ! -f "${abs_file}" ]] && continue

    # Exclusions
    case "${rel_path}" in
        config/server.conf.example | config/vmware-lab.conf.example | *.json | *.png | *.jpg | *.svg | LICENSE | CHANGELOG.md | .gitignore | .gitattributes | .gitmodules | .git/*)
            continue
            ;;
    esac

    # Shell scripts & hooks: full audit
    if [[ "${rel_path}" =~ \.sh$ ]] || [[ "${rel_path}" =~ ^\.agents/hooks/git-hooks/ ]]; then
        # Skip test mock fixture in test_iam_resolution.sh
        if [[ "${rel_path}" != "tests/test_iam_resolution.sh" ]]; then
            check_raw_ports "${abs_file}"
            check_hardcoded_users "${abs_file}"
        fi
        check_hardcoded_ips "${abs_file}"
    # Documentation, templates, configs, workflows: scan for hardcoded IPs (+ ports in workflows/actions)
    elif [[ "${rel_path}" =~ \.(md|template|yml|yaml|conf)$ ]]; then
        check_hardcoded_ips "${abs_file}"
        if [[ "${rel_path}" =~ ^\.github/(workflows|actions)/.*\.ya?ml$ ]]; then
            check_raw_ports "${abs_file}"
        fi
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

# 3. Scan tracked & untracked docs/configs/tests/scripts for personal/provider/environment leakage tokens.
run_leakage_grep() {
    local pattern="$1"
    shift
    local out=""
    local rc=0
    out="$(git -C "${REPO_ROOT}" grep --untracked -niE "${pattern}" -- "$@")" || rc=$?
    if [[ "${rc}" -gt 1 ]]; then
        log_fatal "git grep failed during leakage scan (exit ${rc}; fail-closed)."
    fi
    printf '%s' "${out}"
}

LEAKAGE_PATTERN='(adminvps|solusvm|u2404ser64b|u2604ser64b|dev-u2604ser64b|on this workstation|gh-profiles/my-server|vps-os-reinstall|99-supabase-stack|mcp_mode|supabase-stack)'
leakage_hits="$(
    run_leakage_grep "${LEAKAGE_PATTERN}" \
        '*.md' '.agents/' 'docs/' 'governance/' '.github/' 'config/*.example' 'Makefile' 'tests/' \
        'lib/' 'deploy.sh' 'setup.sh' 'templates/' \
        ':(exclude)CHANGELOG.md' \
        ':(exclude).agents/scripts/audit-magic-numbers.sh' \
        ':(exclude).agents/knowledge/os-matrix-state.json'
)"
if [[ -n "${leakage_hits}" ]]; then
    log_warn "Personal/provider/environment leakage token(s) detected in repository files:"
    while IFS= read -r hit; do
        [[ -z "${hit}" ]] && continue
        log_warn "  ${hit}"
        VIOLATIONS_FOUND=$((VIOLATIONS_FOUND + 1))
    done <<< "${leakage_hits}"
fi

if [[ "${VIOLATIONS_FOUND}" -eq 0 ]]; then
    log_success "Zero Magic Numbers & Operational Literals Audit PASSED cleanly!"
    exit "${EXIT_CODE_SUCCESS}"
else
    log_error "Audit completed with ${VIOLATIONS_FOUND} potential violation(s)."
    exit "${EXIT_CODE_ERROR}"
fi
