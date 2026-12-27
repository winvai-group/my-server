#!/bin/bash
# ==============================================================================
# .agents/scripts/verify-live-server.sh
# Purpose: Non-destructive operator-side live-server verification runner
#          (external SSH/forwarding probes + on-host deploy.sh --verify).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/live_probes.sh
source "${SCRIPT_DIR}/lib/live_probes.sh"

REPO_ROOT="$(get_repo_root)"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"

CONF_FILE="${CD_CONFIG:-}"
DRY_RUN=false

LIVE_TOTAL=0
LIVE_PASSED=0
LIVE_WARN=0
LIVE_FAILED=0
ACTIVE_TUNNEL_PID=""

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Run non-destructive external network probes and on-host security verification
against a live hardened server (safe against service disruption and Fail2ban lockouts).

Options:
  -c, --config <path>   Path to target server *.conf file (or set CD_CONFIG)
  -n, --dry-run         Validate config and preview all probes without network I/O
  -h, --help            Show this help message

Examples:
  $0 --config config/server.conf
  $0 --config config/server.conf --dry-run
  CD_CONFIG=config/server.conf $0
EOF
    exit "${exit_code}"
}

# shellcheck disable=SC2329
cleanup_tunnel() {
    if [[ -n "${ACTIVE_TUNNEL_PID:-}" ]]; then
        kill "${ACTIVE_TUNNEL_PID}" 2> /dev/null || true
        wait "${ACTIVE_TUNNEL_PID}" 2> /dev/null || true
        ACTIVE_TUNNEL_PID=""
    fi
}
trap cleanup_tunnel EXIT

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c | --config)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Missing or invalid value for $1. Pass a *.conf file path or set CD_CONFIG."
                    usage "${EXIT_CODE_INVALID_ARGS}"
                fi
                CONF_FILE="$2"
                shift 2
                ;;
            -n | --dry-run)
                DRY_RUN=true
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
}

record_probe() {
    local name="$1"
    local status="$2"
    local detail="$3"

    LIVE_TOTAL=$((LIVE_TOTAL + 1))
    case "${status}" in
        PASS)
            LIVE_PASSED=$((LIVE_PASSED + 1))
            echo -e "  [ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${name} - ${detail}"
            ;;
        WARN)
            LIVE_WARN=$((LIVE_WARN + 1))
            echo -e "  [ ${COLOR_YELLOW}WARN${COLOR_RESET} ] ${name} - ${detail}"
            ;;
        *)
            LIVE_FAILED=$((LIVE_FAILED + 1))
            echo -e "  [ ${COLOR_RED}FAIL${COLOR_RESET} ] ${name} - ${detail}"
            ;;
    esac
}

validate_and_load_conf() {
    if [[ -z "${CONF_FILE}" ]]; then
        log_error "Target configuration file is required. Use --config <path> or set CD_CONFIG."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi
    if [[ ! -f "${CONF_FILE}" ]]; then
        log_fatal "Configuration file not found: '${CONF_FILE}'."
    fi

    local conf_dir conf_base abs_conf abs_example
    conf_dir="$(cd "$(dirname "${CONF_FILE}")" && pwd)"
    conf_base="$(basename "${CONF_FILE}")"
    abs_conf="${conf_dir}/${conf_base}"
    abs_example="${REPO_ROOT}/config/server.conf.example"

    if [[ "${DRY_RUN}" == false && "${abs_conf}" == "${abs_example}" ]]; then
        log_fatal "Refusing to probe using template '${CONF_FILE}'. Copy config/server.conf.example to a dedicated git-ignored '*.conf' file."
    fi

    "${SCRIPT_DIR}/lib/cd_dry_run_validate.sh" "${REPO_ROOT}" "${abs_conf}"

    # Read verified operational parameters safely via non-executing data-only parser
    local key val
    while IFS= read -r -d '' key && IFS= read -r -d '' val; do
        case "${key}" in
            SERVER_IP) SERVER_IP="${val}" ;;
            TARGET_SSH_PORT) TARGET_SSH_PORT="${val}" ;;
            SSH_USER) SSH_USER="${val}" ;;
            INITIAL_USER) INITIAL_USER="${val}" ;;
            TARGET_ADMIN_USER) TARGET_ADMIN_USER="${val}" ;;
            INITIAL_SSH_KEY_PATH) INITIAL_SSH_KEY_PATH="${val}" ;;
            TARGET_ADMIN_SSH_PUBKEY_FILE) TARGET_ADMIN_SSH_PUBKEY_FILE="${val}" ;;
            SSH_EXTRA_OPTS) SSH_EXTRA_OPTS="${val}" ;;
            SSH_ALLOW_TCP_FORWARDING) SSH_ALLOW_TCP_FORWARDING="${val}" ;;
        esac
    done < <(
        python3 - "${abs_conf}" "${HOME:-}" << 'PYEOF'
import re
import sys

pat = re.compile(r"^\s*([A-Z_][A-Z0-9_]*)\s*=(.*)$")
home_dir = sys.argv[2]
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for raw in f:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = pat.match(raw.rstrip("\r\n"))
        if not m:
            continue
        k, rhs = m.group(1), m.group(2).lstrip()
        if rhs.startswith("'"):
            end = rhs.find("'", 1)
            v = rhs[1:end] if end != -1 else rhs[1:]
        elif rhs.startswith('"'):
            out, i = [], 1
            while i < len(rhs):
                if rhs[i] == "\\" and i + 1 < len(rhs):
                    out.append(rhs[i + 1])
                    i += 2
                elif rhs[i] == '"':
                    break
                else:
                    out.append(rhs[i])
                    i += 1
            v = "".join(out)
            if home_dir:
                v = v.replace("${HOME}", home_dir).replace("$HOME", home_dir)
        else:
            v = re.split(r"\s+#", rhs, maxsplit=1)[0].rstrip()
        sys.stdout.buffer.write(k.encode("utf-8") + b"\0" + v.encode("utf-8") + b"\0")
PYEOF
    )

    SSH_ALLOW_TCP_FORWARDING="${SSH_ALLOW_TCP_FORWARDING:-${DEFAULT_SSH_ALLOW_TCP_FORWARDING}}"
    case "${SSH_ALLOW_TCP_FORWARDING}" in
        true) SSH_ALLOW_TCP_FORWARDING="yes" ;;
        false) SSH_ALLOW_TCP_FORWARDING="no" ;;
    esac
}

run_dry_run_preview() {
    log_info "[DRY-RUN] Live verification preview for '${CONF_FILE}' (host=${SERVER_IP}, port=${TARGET_SSH_PORT}):"
    echo "[DRY-RUN] 1. Probe ${SERVER_IP}:${PORT_SSH_DEFAULT} -> expect NO SSH- banner (closed)"
    echo "[DRY-RUN] 2. Probe ${SERVER_IP}:${TARGET_SSH_PORT} -> expect valid SSH- banner"
    echo "[DRY-RUN] 3. Probe root@${SERVER_IP}:${TARGET_SSH_PORT} (BatchMode=yes) -> expect rejection"
    echo "[DRY-RUN] 4. Probe key-based auth as '${TARGET_ADMIN_USER}' (or non-root INITIAL_USER) -> expect PASS"
    echo "[DRY-RUN] 5. Probe SSH TCP forwarding policy (SSH_ALLOW_TCP_FORWARDING=${SSH_ALLOW_TCP_FORWARDING}):"
    case "${SSH_ALLOW_TCP_FORWARDING}" in
        no)
            echo "[DRY-RUN]    - Expect local (-L) and reverse (-R) forwarding REJECTED"
            ;;
        local)
            echo "[DRY-RUN]    - Expect local (-L) forwarding ALLOWED and reverse (-R) forwarding REJECTED"
            ;;
        yes)
            echo "[DRY-RUN]    - Expect local (-L) forwarding ALLOWED"
            ;;
    esac
    echo "[DRY-RUN] 6. Execute on-host verification: ${REPO_ROOT}/deploy.sh --config '${CONF_FILE}' --verify"
    log_success "[DRY-RUN] Live-server verification preview completed."
}

main() {
    parse_args "$@"
    validate_and_load_conf

    if [[ "${DRY_RUN}" == true ]]; then
        run_dry_run_preview
        exit "${EXIT_CODE_SUCCESS}"
    fi

    echo ""
    echo "================================================================="
    echo "          LIVE SERVER NON-DESTRUCTIVE VERIFICATION               "
    echo "================================================================="
    echo "Target Host : ${SERVER_IP}"
    echo "SSH Port    : ${TARGET_SSH_PORT} (Legacy ${PORT_SSH_DEFAULT} expected closed)"
    echo "Forwarding  : ${SSH_ALLOW_TCP_FORWARDING}"
    echo "================================================================="
    echo ""
    echo "--- A. External Network & SSH Policy Probes ---"

    # 1. Legacy port 22 closed
    if probe_ssh_banner "${SERVER_IP}" "${PORT_SSH_DEFAULT}"; then
        record_probe "External Legacy Port ${PORT_SSH_DEFAULT}" "FAIL" "${SERVER_IP}:${PORT_SSH_DEFAULT} returned an SSH banner!"
    else
        record_probe "External Legacy Port ${PORT_SSH_DEFAULT}" "PASS" "${SERVER_IP}:${PORT_SSH_DEFAULT} is closed/unreachable."
    fi

    # 2. Target SSH port active
    local target_port_open=false
    if probe_ssh_banner "${SERVER_IP}" "${TARGET_SSH_PORT}"; then
        target_port_open=true
        record_probe "External Hardened SSH Port" "PASS" "${SERVER_IP}:${TARGET_SSH_PORT} responds with a valid SSH- banner."
    else
        record_probe "External Hardened SSH Port" "FAIL" "${SERVER_IP}:${TARGET_SSH_PORT} did not return an SSH- banner."
    fi

    local key_file
    key_file="$(resolve_live_key_file)"

    # 3. Root login rejected
    if [[ "${target_port_open}" == "true" ]]; then
        local root_opts=()
        mapfile -t root_opts < <(build_live_ssh_opts "${TARGET_SSH_PORT}" "${key_file}")
        if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${root_opts[@]}" "root@${SERVER_IP}" "true" > /dev/null 2>&1; then
            record_probe "External Root Login Rejection" "FAIL" "root@${SERVER_IP}:${TARGET_SSH_PORT} login unexpectedly succeeded!"
        else
            record_probe "External Root Login Rejection" "PASS" "root@${SERVER_IP}:${TARGET_SSH_PORT} login rejected (BatchMode=yes)."
        fi
    else
        record_probe "External Root Login Rejection" "FAIL" "Cannot verify root rejection: port ${TARGET_SSH_PORT} is unreachable."
    fi

    # 4. Key-based admin authentication (spaced past UFW 6/30s SSH rate-limit window)
    log_info "Waiting ${SSH_RATE_LIMIT_COOLDOWN_SEC}s to clear UFW SSH rate-limit window before key auth & forwarding probes..."
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"

    local live_admin=""
    local candidates=()
    local seen=" "
    local cand
    for cand in "${SSH_USER:-}" "${INITIAL_USER:-}" "${TARGET_ADMIN_USER:-}"; do
        if [[ -z "${cand}" ]] || [[ "${cand}" == "root" && "${cand}" != "${SSH_USER:-}" ]]; then
            continue
        fi
        if [[ "${seen}" != *" ${cand} "* ]]; then
            candidates+=("${cand}")
            seen+="${cand} "
        fi
    done

    if [[ "${target_port_open}" == "true" ]]; then
        for cand in "${candidates[@]}"; do
            local admin_opts=()
            mapfile -t admin_opts < <(build_live_ssh_opts "${TARGET_SSH_PORT}" "${key_file}")
            if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${admin_opts[@]}" "${cand}@${SERVER_IP}" "true" > /dev/null 2>&1; then
                live_admin="${cand}"
                break
            fi
        done
    fi

    if [[ -n "${live_admin}" ]]; then
        record_probe "External Admin Key Auth" "PASS" "Key-based authentication succeeded as '${live_admin}@${SERVER_IP}:${TARGET_SSH_PORT}'."
    else
        record_probe "External Admin Key Auth" "FAIL" "Key-based authentication failed on ${SERVER_IP}:${TARGET_SSH_PORT} (candidates: ${candidates[*]:-none})."
    fi

    # 5. Functional SSH TCP forwarding probe
    if [[ -n "${live_admin}" ]]; then
        case "${SSH_ALLOW_TCP_FORWARDING}" in
            no)
                if test_local_tcp_forwarding "${live_admin}" "${key_file}"; then
                    record_probe "SSH Local Forwarding (-L)" "FAIL" "Local forwarding succeeded despite SSH_ALLOW_TCP_FORWARDING=no!"
                else
                    record_probe "SSH Local Forwarding (-L)" "PASS" "Local forwarding rejected as configured (SSH_ALLOW_TCP_FORWARDING=no)."
                fi
                if test_reverse_tcp_forwarding "${live_admin}" "${key_file}"; then
                    record_probe "SSH Reverse Forwarding (-R)" "FAIL" "Reverse forwarding succeeded despite SSH_ALLOW_TCP_FORWARDING=no!"
                else
                    record_probe "SSH Reverse Forwarding (-R)" "PASS" "Reverse forwarding rejected as configured."
                fi
                ;;
            local)
                if test_local_tcp_forwarding "${live_admin}" "${key_file}"; then
                    record_probe "SSH Local Forwarding (-L)" "PASS" "Loopback forwarding (ssh -L) succeeded (SSH_ALLOW_TCP_FORWARDING=local)."
                else
                    record_probe "SSH Local Forwarding (-L)" "FAIL" "Loopback forwarding (ssh -L) failed despite SSH_ALLOW_TCP_FORWARDING=local!"
                fi
                if test_reverse_tcp_forwarding "${live_admin}" "${key_file}"; then
                    record_probe "SSH Reverse Forwarding (-R)" "FAIL" "Reverse forwarding (ssh -R) succeeded despite GatewayPorts=no / local mode!"
                else
                    record_probe "SSH Reverse Forwarding (-R)" "PASS" "Reverse forwarding (ssh -R) rejected as configured."
                fi
                ;;
            yes)
                if test_local_tcp_forwarding "${live_admin}" "${key_file}"; then
                    record_probe "SSH Local Forwarding (-L)" "PASS" "Loopback forwarding (ssh -L) succeeded (SSH_ALLOW_TCP_FORWARDING=yes)."
                else
                    record_probe "SSH Local Forwarding (-L)" "FAIL" "Loopback forwarding (ssh -L) failed despite SSH_ALLOW_TCP_FORWARDING=yes!"
                fi
                record_probe "SSH Forwarding Least-Privilege" "WARN" "SSH_ALLOW_TCP_FORWARDING=yes; consider 'local' or 'no' for tighter least-privilege."
                ;;
        esac
    else
        record_probe "SSH TCP Forwarding Probe" "FAIL" "Skipped because admin key authentication failed."
    fi

    # 6. On-host verification via deploy.sh --verify (spaced past UFW 6/30s SSH rate-limit window)
    log_info "Waiting ${SSH_RATE_LIMIT_COOLDOWN_SEC}s to clear UFW SSH rate-limit window before on-host verification..."
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    echo ""
    echo "--- B. On-Host Security Verification (deploy.sh --verify) ---"
    local onhost_rc=0
    "${REPO_ROOT}/deploy.sh" --config "${CONF_FILE}" --verify || onhost_rc=$?
    if ((onhost_rc == 0)); then
        record_probe "On-Host Verification Suite" "PASS" "deploy.sh --verify completed with 0 failures."
    else
        record_probe "On-Host Verification Suite" "FAIL" "deploy.sh --verify exited with code ${onhost_rc}."
    fi

    echo ""
    echo "================================================================="
    echo "                 LIVE VERIFICATION SUMMARY                       "
    echo "================================================================="
    echo "Total Probes : ${LIVE_TOTAL}"
    echo "Passed       : ${LIVE_PASSED}"
    echo "Warnings     : ${LIVE_WARN}"
    echo "Failed       : ${LIVE_FAILED}"
    echo "================================================================="

    if ((LIVE_FAILED > 0)); then
        log_error "Live verification failed with ${LIVE_FAILED} failure(s)."
        exit "${EXIT_CODE_ERROR}"
    fi

    log_success "Live server verification completed cleanly (${LIVE_PASSED} passed, ${LIVE_WARN} warning(s))."
    exit "${EXIT_CODE_SUCCESS}"
}

main "$@"
