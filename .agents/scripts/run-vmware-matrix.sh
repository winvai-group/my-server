#!/bin/bash
# ==============================================================================
# .agents/scripts/run-vmware-matrix.sh
# Purpose: Sequential E2E verification across 2 clean Ubuntu LTS VMware clones
#          (24.04 & 26.04) x 4 required profiles (8 runs total, 1 VM at a time),
#          with mandatory clean-baseline revert, reboot persistence, and live
#          probes before every profile attestation. Also supports CD deployment.
# ==============================================================================
set -euo pipefail

_RUN_VMWARE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${_RUN_VMWARE_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${_RUN_VMWARE_DIR}/lib/os_matrix_def.sh"
# shellcheck source=.agents/scripts/lib/vmware_ctl.sh
source "${_RUN_VMWARE_DIR}/lib/vmware_ctl.sh"

REPO_ROOT="$(get_repo_root)"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"

CONF_FILE="${REPO_ROOT}/config/vmware-lab.conf"
PROFILES_MANIFEST="$(get_matrix_profiles_file)"
TARGET_CHOICE="all"
PROFILE_CHOICE="all"
CLEAN_MODE="snapshot"
CD_MODE=false
EXPORT_PROFILES=false
VERIFY_ONLY=false
VERIFY_REBOOT=true
VERIFY_LIVE=true
DRY_RUN=false
RECORD=true
LOG_DIR="${VMWARE_LOG_DIR:-}"
ACTIVE_LOG_DIR=""
SUMMARY_LOG=""

ACTIVE_CLONE_NAME=""
ACTIVE_CLONE_VMX=""
ACTIVE_TMP_CONF=""
ACTIVE_KNOWN_HOSTS=""

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Run sequential real-host deployment & verification on clean VMware clones
(strictly 1 running VM at a time) across Ubuntu LTS targets x profiles,
or deploy to the CD server.

Options:
  -c, --config <path>             Path to VMware lab config (default: config/vmware-lab.conf)
  -t, --target <os_id|all>        Run single Ubuntu target or all sequentially (default: all)
  -p, --profiles <all|id1,id2>    Profiles to run (default: all required profiles)
      --profile <id>              Shorthand for single-profile manual run
      --profiles-manifest <path>  Path to matrix-profiles.json (default: .agents/knowledge/matrix-profiles.json)
      --export-profiles           Export git-ignored local config/profiles/*.conf and exit
      --reclone                   Full-Clone each OS once, then revert clean-baseline before each profile
      --snapshot-revert           Revert clone-* to clean-baseline snapshot before each profile (default)
      --no-reset                  Use existing clone-* state (allowed ONLY for a single profile)
      --cd                        Deploy to Content Delivery server (VMWARE_CD_TARGET)
      --verify-only               Run deploy.sh --verify without re-applying hardening
      --verify-reboot             Reboot VM after hardening and re-verify persistence (default: on)
      --no-verify-reboot          Skip reboot check (diagnostic only; fails gatekeeper)
      --verify-live               Run non-destructive verify-live-server.sh probes (default: on)
      --no-verify-live            Skip live probes (diagnostic only; fails gatekeeper)
      --colocated                 Deprecated alias for --profile colocated-containers
      --no-record                 Do not update os-matrix-state.json
      --log-dir <dir>             Directory for per-profile logs (default: logs/vmware-matrix/<utc-ts>)
  -n, --dry-run                   Preview all (OS x Profile) steps without booting VMs
  -h, --help                      Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c | --config)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            CONF_FILE="$2"
            shift 2
            ;;
        -t | --target)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            TARGET_CHOICE="$2"
            shift 2
            ;;
        -p | --profiles | --profile)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILE_CHOICE="$2"
            shift 2
            ;;
        --profiles-manifest)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            PROFILES_MANIFEST="$2"
            shift 2
            ;;
        --export-profiles)
            EXPORT_PROFILES=true
            shift 1
            ;;
        --reclone)
            CLEAN_MODE="reclone"
            shift 1
            ;;
        --snapshot-revert)
            CLEAN_MODE="snapshot"
            shift 1
            ;;
        --no-reset)
            CLEAN_MODE="existing"
            shift 1
            ;;
        --cd)
            CD_MODE=true
            shift 1
            ;;
        --verify-only)
            VERIFY_ONLY=true
            shift 1
            ;;
        --verify-reboot)
            VERIFY_REBOOT=true
            shift 1
            ;;
        --no-verify-reboot)
            VERIFY_REBOOT=false
            shift 1
            ;;
        --verify-live)
            VERIFY_LIVE=true
            shift 1
            ;;
        --no-verify-live)
            VERIFY_LIVE=false
            shift 1
            ;;
        --colocated)
            log_warn "--colocated is deprecated; mapping to --profile colocated-containers."
            PROFILE_CHOICE="colocated-containers"
            shift 1
            ;;
        --no-record)
            RECORD=false
            shift 1
            ;;
        --log-dir)
            [[ $# -ge 2 ]] || {
                log_error "Missing value for $1"
                usage "${EXIT_CODE_INVALID_ARGS}"
            }
            LOG_DIR="$2"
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

# shellcheck disable=SC2317,SC2329
cleanup_active_vm() {
    if [[ -n "${ACTIVE_TMP_CONF}" && -f "${ACTIVE_TMP_CONF}" ]]; then
        rm -f "${ACTIVE_TMP_CONF}"
    fi
    if [[ -n "${ACTIVE_KNOWN_HOSTS}" && -f "${ACTIVE_KNOWN_HOSTS}" ]]; then
        rm -f "${ACTIVE_KNOWN_HOSTS}"
    fi
    if [[ "${DRY_RUN}" == false && -n "${ACTIVE_CLONE_VMX}" && -n "${VMRUN_BIN:-}" && -x "${VMRUN_BIN:-}" ]]; then
        vm_stop_clean "${VMRUN_BIN}" "${ACTIVE_CLONE_NAME}" "${ACTIVE_CLONE_VMX}" "${VMWARE_STOP_TIMEOUT_SEC:-60}" || true
    fi
}
trap cleanup_active_vm EXIT

if [[ "${EXPORT_PROFILES}" == true ]]; then
    export_args=(
        --config "${CONF_FILE}"
        --target "${TARGET_CHOICE}"
        --profiles "${PROFILE_CHOICE}"
        --profiles-manifest "${PROFILES_MANIFEST}"
    )
    if [[ "${DRY_RUN}" == true ]]; then
        export_args+=(--dry-run)
    fi
    exec "${_RUN_VMWARE_DIR}/generate-profile-confs.sh" "${export_args[@]}"
fi

if [[ ! -f "${CONF_FILE}" ]]; then
    if [[ "${DRY_RUN}" == true && -f "${REPO_ROOT}/config/vmware-lab.conf.example" ]]; then
        log_warn "Local '${CONF_FILE}' not found; using config/vmware-lab.conf.example for --dry-run preview."
        CONF_FILE="${REPO_ROOT}/config/vmware-lab.conf.example"
    else
        log_fatal "Missing VMware lab config '${CONF_FILE}'. Copy config/vmware-lab.conf.example and populate locally."
    fi
fi

# shellcheck source=config/vmware-lab.conf.example
source "${CONF_FILE}"

VMRUN_BIN="${VMRUN_BIN:-}"
VMWARE_VM_ROOT_WIN="${VMWARE_VM_ROOT_WIN:-}"
VMWARE_NETWORK_MODE="${VMWARE_NETWORK_MODE:-auto}"
VMWARE_BASELINE_SNAPSHOT="${VMWARE_BASELINE_SNAPSHOT:-clean-baseline}"
VMWARE_TARGET_ADMIN_USER="${VMWARE_TARGET_ADMIN_USER:-secadmin}"
VMWARE_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT:-${PORT_SSH_DEFAULT}}"
VMWARE_TARGET_ADMIN_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE:-~/.ssh/id_ed25519.pub}"
VMWARE_PRIMARY_DOMAIN_SUFFIX="${VMWARE_PRIMARY_DOMAIN_SUFFIX:-lab.example.invalid}"
VMWARE_BOOT_TIMEOUT_SEC="${VMWARE_BOOT_TIMEOUT_SEC:-180}"
VMWARE_STOP_TIMEOUT_SEC="${VMWARE_STOP_TIMEOUT_SEC:-60}"

if [[ "${DRY_RUN}" == false && ! -x "${VMRUN_BIN}" ]]; then
    log_fatal "vmrun executable not found or not executable at '${VMRUN_BIN}'."
fi

CURRENT_COMMIT="working-tree"
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    CURRENT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "working-tree")"
fi

init_matrix_log_dir() {
    if [[ -z "${ACTIVE_LOG_DIR}" ]]; then
        local run_ts
        run_ts="$(date -u +'%Y%m%d-%H%M%S')"
        ACTIVE_LOG_DIR="${LOG_DIR:-${REPO_ROOT}/logs/vmware-matrix/${run_ts}}"
    fi
    SUMMARY_LOG="${ACTIVE_LOG_DIR}/summary.log"
    if [[ "${DRY_RUN}" == false ]]; then
        mkdir -p "${ACTIVE_LOG_DIR}"
        chmod 700 "${ACTIVE_LOG_DIR}"
        : >> "${SUMMARY_LOG}"
        chmod 600 "${SUMMARY_LOG}"
        log_info "Per-profile VMware logs directory: ${ACTIVE_LOG_DIR}"
    fi
}

run_logged_step() {
    local log_file="$1"
    local step_name="$2"
    shift 2

    printf '\n=== [%s] STEP: %s ===\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "${step_name}" >> "${log_file}"
    local pipe_rc=()
    set +e
    "$@" 2>&1 | tee -a "${log_file}"
    pipe_rc=("${PIPESTATUS[@]}")
    set -e
    local step_rc="${pipe_rc[0]:-1}"
    printf '=== [%s] END: %s (exit=%d) ===\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "${step_name}" "${step_rc}" >> "${log_file}"
    return "${step_rc}"
}

run_logged_in_shell() {
    local log_file="$1"
    local step_name="$2"
    shift 2

    local step_tmp=""
    step_tmp="$(mktemp)"
    chmod 600 "${step_tmp}"
    printf '\n=== [%s] STEP: %s ===\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "${step_name}" >> "${log_file}"
    local step_rc=0
    "$@" > "${step_tmp}" 2>&1 || step_rc=$?
    tee -a "${log_file}" < "${step_tmp}"
    rm -f "${step_tmp}"
    printf '=== [%s] END: %s (exit=%d) ===\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "${step_name}" "${step_rc}" >> "${log_file}"
    return "${step_rc}"
}

extract_sanitized_log_reason() {
    local log_file="$1"
    if [[ ! -f "${log_file}" ]]; then
        return 0
    fi
    python3 - "${log_file}" << 'PYEOF' 2> /dev/null || true
import re
import sys

ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ipv4_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
home_re = re.compile(r"/home/[A-Za-z0-9._-]+")
ts_re = re.compile(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]\s*")

lines = []
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        cleaned = ansi_re.sub("", raw).strip()
        if not cleaned or cleaned.startswith("==="):
            continue
        lines.append(cleaned)

picked = ""
for ln in reversed(lines):
    if "[FATAL]" in ln or "[ERROR]" in ln:
        picked = ln
        break
if not picked and lines:
    picked = lines[-1]

picked = ts_re.sub("", picked)
picked = ipv4_re.sub("<IP>", picked)
picked = home_re.sub("<HOME>", picked)
picked = re.sub(r"\s+", " ", picked).strip()
# Avoid breaking comma-delimited details formatting and cap length
max_reason_len = 160
picked = picked.replace(";", " ")[:max_reason_len]
print(picked)
PYEOF
}

record_summary_line() {
    local status_label="$1"
    local os_id="$2"
    local profile_id="$3"
    local step_name="$4"
    local exit_code="$5"
    local log_name="$6"
    local reason="${7:-}"

    if [[ -n "${SUMMARY_LOG}" && -f "${SUMMARY_LOG}" ]]; then
        printf '[%s] %s os=%s profile=%s step=%s exit=%s log=%s%s\n' \
            "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
            "${status_label}" \
            "${os_id}" \
            "${profile_id}" \
            "${step_name}" \
            "${exit_code}" \
            "${log_name}" \
            "${reason:+ reason=${reason}}" >> "${SUMMARY_LOG}"
    fi
}

run_single_vm_profile() {
    local entry="$1"
    local is_cd="$2"
    local profile_id="$3"
    local profile_overrides_json="$4"
    local effective_clean_mode="$5"

    local os_id template_name clone_name init_user init_pass host_ip nat_ip priv_esc
    IFS='|' read -r os_id template_name clone_name init_user init_pass host_ip nat_ip priv_esc <<< "${entry}"

    assert_clone_vm_name "${clone_name}"

    local template_vmx
    template_vmx="$(build_vmx_win_path "${VMWARE_VM_ROOT_WIN}" "${template_name}")"
    local clone_vmx
    clone_vmx="$(build_vmx_win_path "${VMWARE_VM_ROOT_WIN}" "${clone_name}")"
    local tmp_conf="${REPO_ROOT}/config/vmware-active-${os_id}-${profile_id}.conf"
    local profile_log_name="${os_id}-${profile_id}.log"
    local profile_log="${ACTIVE_LOG_DIR}/${profile_log_name}"
    local failed_step=""
    local sanitized_reason=""

    log_info "============================================================"
    log_info "VMware Target: ${os_id} | Profile: ${profile_id} | Clone: ${clone_name} | Clean: ${effective_clean_mode}"
    log_info "============================================================"

    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] 0. Log output to '${profile_log}'"
        echo "[DRY-RUN] 1. Verify 0 running VMs via vmrun list"
        echo "[DRY-RUN] 2. Prepare clean clone '${clone_name}' (mode=${effective_clean_mode}, snapshot='${VMWARE_BASELINE_SNAPSHOT}', source='${template_name}')"
        echo "[DRY-RUN] 3. Start '${clone_vmx}' nogui"
        echo "[DRY-RUN] 4. Wait SSH on port ${PORT_SSH_DEFAULT} (nat=${nat_ip}, host_only=${host_ip})"
        echo "[DRY-RUN] 5. Render '${tmp_conf}' via generate-test-conf.sh --json-stdin (profile='${profile_id}', verify_reboot=${VERIFY_REBOOT}, verify_live=${VERIFY_LIVE})"
        if [[ "${VERIFY_ONLY}" == true ]]; then
            echo "[DRY-RUN] 6. Execute ./deploy.sh --config '${tmp_conf}' --verify"
        else
            echo "[DRY-RUN] 6. Execute ./deploy.sh --config '${tmp_conf}' --reset-host-keys && ./deploy.sh --config '${tmp_conf}' --verify"
        fi
        if [[ "${VERIFY_REBOOT}" == true ]]; then
            echo "[DRY-RUN] 6b. Reboot '${clone_name}', wait SSH on port ${VMWARE_TARGET_SSH_PORT}, and re-run ./deploy.sh --config '${tmp_conf}' --verify"
        fi
        if [[ "${VERIFY_LIVE}" == true ]]; then
            echo "[DRY-RUN] 6c. Execute external SSH/forwarding probes via verify-live-server.sh --config '${tmp_conf}'"
        fi
        echo "[DRY-RUN] 7. Delete '${tmp_conf}' and stop '${clone_name}' cleanly before next run"
        return 0
    fi

    printf '=== [%s] START os=%s profile=%s clone=%s clean=%s commit=%s ===\n' \
        "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "${os_id}" "${profile_id}" "${clone_name}" "${effective_clean_mode}" "${CURRENT_COMMIT}" > "${profile_log}"
    chmod 600 "${profile_log}"
    log_info "Profile log file: ${profile_log}"

    ACTIVE_CLONE_NAME="${clone_name}"
    ACTIVE_CLONE_VMX="${clone_vmx}"
    ACTIVE_TMP_CONF="${tmp_conf}"

    if ! run_logged_step "${profile_log}" "clone_prepare" vm_prepare_clean_clone "${VMRUN_BIN}" "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "${effective_clean_mode}" "${VMWARE_BASELINE_SNAPSHOT}"; then
        ACTIVE_CLONE_NAME=""
        ACTIVE_CLONE_VMX=""
        sanitized_reason="$(extract_sanitized_log_reason "${profile_log}")"
        record_summary_line "FAIL" "${os_id}" "${profile_id}" "clone_prepare" "1" "${profile_log_name}" "${sanitized_reason}"
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "FAIL" "${CURRENT_COMMIT}" "VMware clone preparation failed for ${clone_name} (${effective_clean_mode}, log=${profile_log_name}${sanitized_reason:+, reason=${sanitized_reason}})" "real" "vmware-runner" "false" "false" "${PROFILES_MANIFEST}"
        fi
        return 1
    fi

    if ! run_logged_step "${profile_log}" "vm_start" vm_start_nogui "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}"; then
        ACTIVE_CLONE_NAME=""
        ACTIVE_CLONE_VMX=""
        sanitized_reason="$(extract_sanitized_log_reason "${profile_log}")"
        record_summary_line "FAIL" "${os_id}" "${profile_id}" "vm_start" "1" "${profile_log_name}" "${sanitized_reason}"
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "FAIL" "${CURRENT_COMMIT}" "VMware start failed for ${clone_name} (log=${profile_log_name}${sanitized_reason:+, reason=${sanitized_reason}})" "real" "vmware-runner" "false" "false" "${PROFILES_MANIFEST}"
        fi
        return 1
    fi

    local check_port="${PORT_SSH_DEFAULT}"
    if [[ "${VERIFY_ONLY}" == true ]]; then
        check_port="${VMWARE_TARGET_SSH_PORT}"
    fi

    local active_ip=""
    local wait_err_file=""
    wait_err_file="$(mktemp)"
    if ! active_ip="$(vm_wait_ssh "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}" "${check_port}" "${VMWARE_NETWORK_MODE}" "${VMWARE_BOOT_TIMEOUT_SEC}" 2> "${wait_err_file}")"; then
        cat "${wait_err_file}" >> "${profile_log}"
        cat "${wait_err_file}" >&2
        rm -f "${wait_err_file}"
        vm_stop_clean "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
        ACTIVE_CLONE_NAME=""
        ACTIVE_CLONE_VMX=""
        sanitized_reason="$(extract_sanitized_log_reason "${profile_log}")"
        record_summary_line "FAIL" "${os_id}" "${profile_id}" "wait_ssh" "1" "${profile_log_name}" "${sanitized_reason}"
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "FAIL" "${CURRENT_COMMIT}" "Timed out waiting for SSH on ${clone_name} (port ${check_port}, log=${profile_log_name})" "real" "vmware-runner" "false" "false" "${PROFILES_MANIFEST}"
        fi
        return 1
    fi
    cat "${wait_err_file}" >> "${profile_log}"
    cat "${wait_err_file}" >&2
    rm -f "${wait_err_file}"

    local post_admin_user="${VMWARE_TARGET_ADMIN_USER}"
    if [[ "${init_user}" != "root" ]]; then
        post_admin_user="${init_user}"
    fi
    local privkey_path="${VMWARE_TARGET_ADMIN_PUBKEY_FILE%.pub}"
    privkey_path="${privkey_path/#\~/${HOME}}"

    local verify_priv_esc="${priv_esc}"
    if [[ "${verify_priv_esc}" == "none" || "${verify_priv_esc}" == "su" ]]; then
        verify_priv_esc="sudo_password"
    fi

    local ssh_extra_opts=""
    # shellcheck disable=SC2317,SC2329 # Invoked indirectly via run_logged_in_shell
    pin_vm_host_key() {
        local target_ip="$1"
        local target_port="$2"
        if [[ -z "${ACTIVE_KNOWN_HOSTS}" ]]; then
            ACTIVE_KNOWN_HOSTS="$(mktemp /tmp/vmware-known-hosts.XXXXXX)"
            chmod 600 "${ACTIVE_KNOWN_HOSTS}"
        fi
        local scanned=""
        local attempt
        for attempt in 1 2 3; do
            scanned="$(timeout 10s ssh-keyscan -T 5 -t ed25519 -p "${target_port}" "${target_ip}" < /dev/null 2> /dev/null || true)"
            if [[ -n "${scanned}" ]]; then
                break
            fi
            log_warn "ssh-keyscan attempt ${attempt}/3 returned empty for ${target_ip}:${target_port}; retrying..."
            sleep 2
        done
        if [[ -z "${scanned}" ]]; then
            log_error "Failed to scan SSH host key for ${target_ip}:${target_port} on '${clone_name}'."
            return 1
        fi
        printf '%s\n' "${scanned}" > "${ACTIVE_KNOWN_HOSTS}"
        chmod 600 "${ACTIVE_KNOWN_HOSTS}"
        ssh_extra_opts="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
    }

    if ! run_logged_in_shell "${profile_log}" "ssh_keyscan" pin_vm_host_key "${active_ip}" "${check_port}"; then
        rm -f "${ACTIVE_KNOWN_HOSTS}"
        ACTIVE_KNOWN_HOSTS=""
        vm_stop_clean "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
        ACTIVE_CLONE_NAME=""
        ACTIVE_CLONE_VMX=""
        sanitized_reason="$(extract_sanitized_log_reason "${profile_log}")"
        record_summary_line "FAIL" "${os_id}" "${profile_id}" "ssh_keyscan" "1" "${profile_log_name}" "${sanitized_reason}"
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "FAIL" "${CURRENT_COMMIT}" "ssh-keyscan failed for ${clone_name} (port ${check_port}, log=${profile_log_name})" "real" "vmware-runner" "false" "false" "${PROFILES_MANIFEST}"
        fi
        return 1
    fi

    # Precedence: server.conf.example -> manifest overrides -> runtime lab connection keys
    PROFILE_OVERRIDES_JSON="${profile_overrides_json}" \
        VM_CONF_SERVER_IP="${active_ip}" \
        VM_CONF_INITIAL_USER="${init_user}" \
        VM_CONF_INITIAL_SSH_PORT="${PORT_SSH_DEFAULT}" \
        VM_CONF_SUDO_PASSWORD="${init_pass}" \
        VM_CONF_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT}" \
        VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        VM_CONF_TARGET_HOSTNAME="${clone_name}" \
        VM_CONF_PRIMARY_DOMAIN="${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        VM_CONF_INITIAL_AUTH_METHOD="password" \
        VM_CONF_INITIAL_PRIV_ESC="${priv_esc}" \
        VM_CONF_INITIAL_PASSWORD="${init_pass}" \
        VM_CONF_TARGET_ADMIN_USER="${VMWARE_TARGET_ADMIN_USER}" \
        VM_CONF_SSH_EXTRA_OPTS="${ssh_extra_opts}" \
        python3 - << 'PYEOF' | "${_RUN_VMWARE_DIR}/generate-test-conf.sh" --output "${tmp_conf}" --json-stdin
import json
import os

d = json.loads(os.environ["PROFILE_OVERRIDES_JSON"])
runtime = {
    "SERVER_IP": os.environ["VM_CONF_SERVER_IP"],
    "INITIAL_USER": os.environ["VM_CONF_INITIAL_USER"],
    "INITIAL_SSH_PORT": os.environ["VM_CONF_INITIAL_SSH_PORT"],
    "SUDO_PASSWORD": os.environ["VM_CONF_SUDO_PASSWORD"],
    "TARGET_SSH_PORT": os.environ["VM_CONF_TARGET_SSH_PORT"],
    "TARGET_ADMIN_SSH_PUBKEY_FILE": os.environ["VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE"],
    "TARGET_HOSTNAME": os.environ["VM_CONF_TARGET_HOSTNAME"],
    "PRIMARY_DOMAIN": os.environ["VM_CONF_PRIMARY_DOMAIN"],
    "INITIAL_AUTH_METHOD": os.environ["VM_CONF_INITIAL_AUTH_METHOD"],
    "INITIAL_PRIVILEGE_ESCALATION": os.environ["VM_CONF_INITIAL_PRIV_ESC"],
    "INITIAL_PASSWORD": os.environ["VM_CONF_INITIAL_PASSWORD"],
    "TARGET_ADMIN_USER": os.environ["VM_CONF_TARGET_ADMIN_USER"],
    "SSH_EXTRA_OPTS": os.environ["VM_CONF_SSH_EXTRA_OPTS"],
}
d.update(runtime)
print(json.dumps(d))
PYEOF

    # shellcheck disable=SC2317,SC2329 # Invoked indirectly via run_logged_in_shell
    render_verify_conf() {
        local target_ip="$1"
        pin_vm_host_key "${target_ip}" "${VMWARE_TARGET_SSH_PORT}" || return 1
        PROFILE_OVERRIDES_JSON="${profile_overrides_json}" \
            VM_CONF_SERVER_IP="${target_ip}" \
            VM_CONF_INITIAL_USER="${init_user}" \
            VM_CONF_INITIAL_SSH_PORT="${PORT_SSH_DEFAULT}" \
            VM_CONF_SUDO_PASSWORD="${init_pass}" \
            VM_CONF_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT}" \
            VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
            VM_CONF_TARGET_HOSTNAME="${clone_name}" \
            VM_CONF_PRIMARY_DOMAIN="${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
            VM_CONF_SSH_PORT="${VMWARE_TARGET_SSH_PORT}" \
            VM_CONF_SSH_USER="${post_admin_user}" \
            VM_CONF_INITIAL_AUTH_METHOD="key" \
            VM_CONF_INITIAL_SSH_KEY_PATH="${privkey_path}" \
            VM_CONF_INITIAL_PRIV_ESC="${verify_priv_esc}" \
            VM_CONF_TARGET_ADMIN_USER="${post_admin_user}" \
            VM_CONF_SSH_EXTRA_OPTS="${ssh_extra_opts}" \
            python3 - << 'PYEOF' | "${_RUN_VMWARE_DIR}/generate-test-conf.sh" --output "${tmp_conf}" --json-stdin
import json
import os

d = json.loads(os.environ["PROFILE_OVERRIDES_JSON"])
runtime = {
    "SERVER_IP": os.environ["VM_CONF_SERVER_IP"],
    "INITIAL_USER": os.environ["VM_CONF_INITIAL_USER"],
    "INITIAL_SSH_PORT": os.environ["VM_CONF_INITIAL_SSH_PORT"],
    "SUDO_PASSWORD": os.environ["VM_CONF_SUDO_PASSWORD"],
    "TARGET_SSH_PORT": os.environ["VM_CONF_TARGET_SSH_PORT"],
    "TARGET_ADMIN_SSH_PUBKEY_FILE": os.environ["VM_CONF_TARGET_ADMIN_SSH_PUBKEY_FILE"],
    "TARGET_HOSTNAME": os.environ["VM_CONF_TARGET_HOSTNAME"],
    "PRIMARY_DOMAIN": os.environ["VM_CONF_PRIMARY_DOMAIN"],
    "SSH_PORT": os.environ["VM_CONF_SSH_PORT"],
    "SSH_USER": os.environ["VM_CONF_SSH_USER"],
    "INITIAL_AUTH_METHOD": os.environ["VM_CONF_INITIAL_AUTH_METHOD"],
    "INITIAL_SSH_KEY_PATH": os.environ["VM_CONF_INITIAL_SSH_KEY_PATH"],
    "INITIAL_PRIVILEGE_ESCALATION": os.environ["VM_CONF_INITIAL_PRIV_ESC"],
    "TARGET_ADMIN_USER": os.environ["VM_CONF_TARGET_ADMIN_USER"],
    "SSH_EXTRA_OPTS": os.environ["VM_CONF_SSH_EXTRA_OPTS"],
}
d.update(runtime)
print(json.dumps(d))
PYEOF
    }

    local deploy_opts=(--config "${tmp_conf}")
    if [[ "${effective_clean_mode}" != "existing" ]]; then
        deploy_opts+=(--reset-host-keys)
    fi

    local status=0
    local did_reboot=false
    local did_live=false

    if [[ "${VERIFY_ONLY}" == true ]]; then
        run_logged_in_shell "${profile_log}" "render_verify_conf" render_verify_conf "${active_ip}" || {
            status=$?
            failed_step="render_verify_conf"
        }
        if [[ "${status}" -eq 0 ]]; then
            log_info "Waiting ${SSH_RATE_LIMIT_COOLDOWN_SEC}s to clear UFW SSH rate-limit window before post-deploy --verify..."
            sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
            run_logged_step "${profile_log}" "verify" "${REPO_ROOT}/deploy.sh" --config "${tmp_conf}" --verify || {
                status=$?
                failed_step="verify"
            }
        fi
    else
        run_logged_step "${profile_log}" "deploy" "${REPO_ROOT}/deploy.sh" "${deploy_opts[@]}" || {
            status=$?
            failed_step="deploy"
        }
        if [[ "${status}" -eq 0 ]]; then
            run_logged_in_shell "${profile_log}" "render_verify_conf" render_verify_conf "${active_ip}" || {
                status=$?
                failed_step="render_verify_conf"
            }
        fi
        if [[ "${status}" -eq 0 ]]; then
            log_info "Waiting ${SSH_RATE_LIMIT_COOLDOWN_SEC}s to clear UFW SSH rate-limit window before post-deploy --verify..."
            sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
            run_logged_step "${profile_log}" "verify" "${REPO_ROOT}/deploy.sh" --config "${tmp_conf}" --verify || {
                status=$?
                failed_step="verify"
            }
        fi
    fi

    if [[ "${status}" -eq 0 && "${VERIFY_REBOOT}" == true ]]; then
        log_info "Rebooting '${clone_name}' (${profile_id}) to verify post-reboot persistence..."
        vm_stop_clean "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
        if ! run_logged_step "${profile_log}" "reboot_start" vm_start_nogui "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}"; then
            status=1
            failed_step="reboot_start"
        else
            local reboot_ip=""
            local reboot_err_file=""
            reboot_err_file="$(mktemp)"
            if ! reboot_ip="$(vm_wait_ssh "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}" "${VMWARE_TARGET_SSH_PORT}" "${VMWARE_NETWORK_MODE}" "${VMWARE_BOOT_TIMEOUT_SEC}" 2> "${reboot_err_file}")"; then
                cat "${reboot_err_file}" >> "${profile_log}"
                cat "${reboot_err_file}" >&2
                rm -f "${reboot_err_file}"
                status=1
                failed_step="reboot_wait_ssh"
            else
                cat "${reboot_err_file}" >> "${profile_log}"
                cat "${reboot_err_file}" >&2
                rm -f "${reboot_err_file}"
                run_logged_in_shell "${profile_log}" "reboot_render_verify_conf" render_verify_conf "${reboot_ip}" || {
                    status=$?
                    failed_step="reboot_render_verify_conf"
                }
                if [[ "${status}" -eq 0 ]]; then
                    log_info "Waiting ${SSH_RATE_LIMIT_COOLDOWN_SEC}s to clear UFW SSH rate-limit window before post-reboot --verify..."
                    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
                    run_logged_step "${profile_log}" "reboot_verify" "${REPO_ROOT}/deploy.sh" --config "${tmp_conf}" --verify || {
                        status=$?
                        failed_step="reboot_verify"
                    }
                    if [[ "${status}" -eq 0 ]]; then
                        did_reboot=true
                    fi
                fi
            fi
        fi
    fi

    if [[ "${status}" -eq 0 && "${VERIFY_LIVE}" == true ]]; then
        log_info "Running external live probes on '${clone_name}' (${profile_id}) via verify-live-server.sh..."
        if run_logged_step "${profile_log}" "verify_live" "${_RUN_VMWARE_DIR}/verify-live-server.sh" --config "${tmp_conf}"; then
            did_live=true
        else
            status=$?
            failed_step="verify_live"
        fi
    fi

    rm -f "${tmp_conf}"
    ACTIVE_TMP_CONF=""
    if [[ -n "${ACTIVE_KNOWN_HOSTS}" ]]; then
        rm -f "${ACTIVE_KNOWN_HOSTS}"
        ACTIVE_KNOWN_HOSTS=""
    fi

    vm_stop_clean "${VMRUN_BIN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
    ACTIVE_CLONE_NAME=""
    ACTIVE_CLONE_VMX=""

    if [[ "${status}" -eq 0 ]]; then
        record_summary_line "PASS" "${os_id}" "${profile_id}" "complete" "0" "${profile_log_name}"
        log_success "VMware target '${os_id}' profile '${profile_id}' (${clone_name}) PASSED! (log: ${profile_log})"
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "PASS" "${CURRENT_COMMIT}" "VMware E2E passed on ${clone_name} (reboot=${did_reboot}, live=${did_live})" "real" "vmware-runner" "${did_reboot}" "${did_live}" "${PROFILES_MANIFEST}"
        fi
        return 0
    else
        sanitized_reason="$(extract_sanitized_log_reason "${profile_log}")"
        record_summary_line "FAIL" "${os_id}" "${profile_id}" "${failed_step:-unknown}" "${status}" "${profile_log_name}" "${sanitized_reason}"
        log_error "VMware target '${os_id}' profile '${profile_id}' (${clone_name}) FAILED (step=${failed_step:-unknown}, exit=${status})!"
        log_error "Detailed log saved to: ${profile_log}"
        if [[ -n "${sanitized_reason}" ]]; then
            log_error "Last error line: ${sanitized_reason}"
        fi
        if [[ "${is_cd}" == false && "${RECORD}" == true ]]; then
            update_os_profile_status "${os_id}" "${profile_id}" "FAIL" "${CURRENT_COMMIT}" "VMware E2E failed on ${clone_name} (step=${failed_step:-unknown}, exit=${status}, reboot=${did_reboot}, live=${did_live}, log=${profile_log_name}${sanitized_reason:+, reason=${sanitized_reason}})" "real" "vmware-runner" "${did_reboot}" "${did_live}" "${PROFILES_MANIFEST}"
        fi
        return 1
    fi
}

main() {
    init_matrix_log_dir
    if [[ "${CD_MODE}" == true ]]; then
        if [[ -z "${VMWARE_CD_TARGET:-}" ]]; then
            log_fatal "VMWARE_CD_TARGET is not defined in '${CONF_FILE}'."
        fi
        local cd_overrides="{}"
        local cd_profile="cd"
        if [[ "${PROFILE_CHOICE}" != "all" ]]; then
            cd_profile="${PROFILE_CHOICE}"
            cd_overrides="$(get_matrix_profile_overrides_json "${PROFILES_MANIFEST}" "${cd_profile}")"
        fi
        log_info "Starting Content Delivery (CD) deployment to '${VMWARE_CD_TARGET%%|*}' (profile=${cd_profile})..."
        run_single_vm_profile "${VMWARE_CD_TARGET}" true "${cd_profile}" "${cd_overrides}" "${CLEAN_MODE}"
        exit $?
    fi

    validate_matrix_profiles_manifest "${PROFILES_MANIFEST}" || log_fatal "Invalid matrix profiles manifest: '${PROFILES_MANIFEST}'."

    local selected_profiles=()
    mapfile -t selected_profiles < <(resolve_matrix_profiles "${PROFILES_MANIFEST}" "${PROFILE_CHOICE}")

    if [[ "${CLEAN_MODE}" == "existing" && "${#selected_profiles[@]}" -gt 1 ]]; then
        log_fatal "--no-reset is forbidden with more than 1 profile (${#selected_profiles[@]} selected). Use --reclone or --snapshot-revert for clean per-profile isolation."
    fi

    if [[ "${VERIFY_REBOOT}" == false || "${VERIFY_LIVE}" == false ]]; then
        log_warn "Diagnostic omission active (verify_reboot=${VERIFY_REBOOT}, verify_live=${VERIFY_LIVE}). Recorded run will NOT satisfy Main Branch Gatekeeper!"
    fi

    if [[ "${#VMWARE_TEST_TARGETS[@]}" -eq 0 ]]; then
        log_fatal "VMWARE_TEST_TARGETS array is empty in '${CONF_FILE}'."
    fi

    local selected_os=()
    local entry os_id
    for entry in "${VMWARE_TEST_TARGETS[@]}"; do
        os_id="${entry%%|*}"
        if [[ "${TARGET_CHOICE}" == "all" || "${TARGET_CHOICE}" == "${os_id}" ]]; then
            selected_os+=("${entry}")
        fi
    done

    if [[ "${#selected_os[@]}" -eq 0 ]]; then
        log_error "No VMware target matched '${TARGET_CHOICE}'."
        usage "${EXIT_CODE_INVALID_ARGS}"
    fi

    local total=0
    local passed=0
    local failed=0
    local entry_rc=0
    local first_profile_for_os=true
    local effective_clean=""
    local profile_id=""
    local profile_overrides=""

    for entry in "${selected_os[@]}"; do
        first_profile_for_os=true
        for profile_id in "${selected_profiles[@]}"; do
            total=$((total + 1))
            if [[ "${CLEAN_MODE}" == "reclone" && "${first_profile_for_os}" == true ]]; then
                effective_clean="reclone"
            elif [[ "${CLEAN_MODE}" == "existing" ]]; then
                effective_clean="existing"
            else
                # Always revert to clean-baseline before EVERY subsequent profile (strict isolation)
                effective_clean="snapshot"
            fi
            first_profile_for_os=false

            profile_overrides="$(get_matrix_profile_overrides_json "${PROFILES_MANIFEST}" "${profile_id}")"
            entry_rc=0
            set +e
            run_single_vm_profile "${entry}" false "${profile_id}" "${profile_overrides}" "${effective_clean}"
            entry_rc=$?
            set -e
            if [[ "${entry_rc}" -eq 0 ]]; then
                passed=$((passed + 1))
            else
                failed=$((failed + 1))
            fi
        done
    done

    log_info "============================================================"
    log_info "VMware Sequential Matrix Summary: Total=${total}, Passed=${passed}, Failed=${failed}"
    if [[ -n "${SUMMARY_LOG}" && "${DRY_RUN}" == false ]]; then
        log_info "Summary & per-profile logs: ${ACTIVE_LOG_DIR}"
    fi
    log_info "============================================================"

    if [[ "${failed}" -gt 0 ]]; then
        exit "${EXIT_CODE_ERROR}"
    fi
    exit "${EXIT_CODE_SUCCESS}"
}

main "$@"
