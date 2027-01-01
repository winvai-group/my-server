#!/bin/bash
# ==============================================================================
# .agents/scripts/verify-flags-vmware.sh
# Purpose: Sequential real-host VMware CLI flag matrix (§5) & 7-step idempotency
#          and rollback stress protocol (§6) across Ubuntu 24.04 & 26.04 LTS
#          clones (strictly 1 running VM at a time).
# ==============================================================================
set -euo pipefail

_VERIFY_FLAGS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${_VERIFY_FLAGS_DIR}/lib/common.sh"
# shellcheck source=.agents/scripts/lib/os_matrix_def.sh
source "${_VERIFY_FLAGS_DIR}/lib/os_matrix_def.sh"
# shellcheck source=.agents/scripts/lib/vmware_ctl.sh
source "${_VERIFY_FLAGS_DIR}/lib/vmware_ctl.sh"

REPO_ROOT="$(get_repo_root)"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"

# Named constants for seeded §6 idempotency workload & custom TLS fixture
readonly SEED_APP_TCP_PORT=8443
readonly SEED_WG_UDP_PORT=51820
readonly SEED_APP_COMMENT="preexisting-app"
readonly SEED_WG_COMMENT="preexisting-wg"
readonly SEED_CUSTOM_CERT_DIR="/etc/ssl/custom"
readonly SEED_CUSTOM_CERT_PATH="/etc/ssl/custom/app.crt"
readonly SEED_CUSTOM_KEY_PATH="/etc/ssl/custom/app.key"
readonly SEED_RESTIC_BACKUP_REPO="/var/backups/restic-repo"
readonly SEED_RESTIC_PASS_MIN_LEN=16
readonly REMOTE_STAGE_DIR="/tmp/lhs-verify-flags"
readonly REMOTE_CONF_DIR="/tmp/lhs-verify-confs"
readonly TEST_PHASE_OUT_OF_RANGE_LOW=0
readonly TEST_PHASE_OUT_OF_RANGE_HIGH=7
readonly TEST_DEPLOY_PHASE_INVALID=9
readonly MAX_REMOTE_CMD_TIMEOUT_SEC=1200

CONF_FILE="${REPO_ROOT}/config/vmware-lab.conf"
TARGET_CHOICE="all"
LOG_DIR=""
DRY_RUN=false

RESOLVED_VMRUN=""
ACTIVE_CLONE_NAME=""
ACTIVE_CLONE_VMX=""
ACTIVE_TMP_CONF=""
ACTIVE_KNOWN_HOSTS=""
ACTIVE_EXTRA_TMP_FILES=()

MASTER_COMMANDS_LOG=""
TOTAL_ASSERTIONS=0
PASSED_ASSERTIONS=0
FAILED_ASSERTIONS=0

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Execute the complete CLI flag verification matrix (§5) and 7-step idempotency &
rollback stress protocol (§6) sequentially on real Ubuntu 24.04 & 26.04 VMware VMs.

Options:
  -c, --config <path>     Path to VMware lab config (default: config/vmware-lab.conf)
  -t, --target <os|all>   Target OS: ubuntu-24.04, ubuntu-26.04, or all (default: all)
      --log-dir <dir>     Output directory for evidence logs (default: logs/vmware-flags/<utc-ts>)
  -n, --dry-run           Preview planned VMware flag & idempotency steps without booting VMs
  -h, --help              Show this help message
EOF
    exit "${exit_code}"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c | --config)
                [[ $# -ge 2 && -n "${2:-}" && "${2:0:1}" != "-" ]] || {
                    log_error "Missing value for $1"
                    usage "${EXIT_CODE_INVALID_ARGS}"
                }
                CONF_FILE="$2"
                shift 2
                ;;
            -t | --target)
                [[ $# -ge 2 && -n "${2:-}" && "${2:0:1}" != "-" ]] || {
                    log_error "Missing value for $1"
                    usage "${EXIT_CODE_INVALID_ARGS}"
                }
                case "$2" in
                    all | ubuntu-24.04 | ubuntu-26.04)
                        TARGET_CHOICE="$2"
                        ;;
                    *)
                        log_error "Invalid target '$2'. Expected 'ubuntu-24.04', 'ubuntu-26.04', or 'all'."
                        usage "${EXIT_CODE_INVALID_ARGS}"
                        ;;
                esac
                shift 2
                ;;
            --log-dir)
                [[ $# -ge 2 && -n "${2:-}" && "${2:0:1}" != "-" ]] || {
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
}

# shellcheck disable=SC2317,SC2329
cleanup_active_vm() {
    local f
    if [[ -n "${ACTIVE_TMP_CONF}" && -f "${ACTIVE_TMP_CONF}" ]]; then
        rm -f "${ACTIVE_TMP_CONF}"
    fi
    if [[ -n "${ACTIVE_KNOWN_HOSTS}" && -f "${ACTIVE_KNOWN_HOSTS}" ]]; then
        rm -f "${ACTIVE_KNOWN_HOSTS}"
    fi
    for f in "${ACTIVE_EXTRA_TMP_FILES[@]:-}"; do
        if [[ -n "${f}" && -e "${f}" ]]; then
            rm -rf "${f}"
        fi
    done
    if [[ "${DRY_RUN}" == false && -n "${ACTIVE_CLONE_VMX}" && -n "${RESOLVED_VMRUN}" && -x "${RESOLVED_VMRUN}" ]]; then
        vm_stop_clean "${RESOLVED_VMRUN}" "${ACTIVE_CLONE_NAME}" "${ACTIVE_CLONE_VMX}" "${VMWARE_STOP_TIMEOUT_SEC:-60}" || true
    fi
    if [[ "${DRY_RUN}" == false && -n "${LOG_DIR}" && -d "${LOG_DIR}" ]]; then
        generate_sha256sums "${LOG_DIR}" || true
    fi
}
trap cleanup_active_vm EXIT

resolve_targets() {
    if [[ "${TARGET_CHOICE}" == "all" ]]; then
        printf '%s\n' "ubuntu-24.04" "ubuntu-26.04"
    else
        printf '%s\n' "${TARGET_CHOICE}"
    fi
}

print_plan_for_target() {
    local target="$1"
    cat << EOF
[DRY-RUN] Target: ${target} (config: ${CONF_FILE}, evidence dir: ${LOG_DIR}/${target})
  1. Revert VMware clone to clean-baseline snapshot (sequential, 1 VM at a time)
  2. Capture state-before.txt on clean baseline
  3. Test setup.sh flags (§5.1): -h, --help, --config, --dry-run, --phase 1..6, --verify, --rollback, mutual exclusion, unknown flag, negative inputs
  4. Test deploy.sh flags (§5.2): -h, --help, --config, --local, --dry-run, --phase 1..6, --verify, --rollback (incl. injection reject), --reset-host-keys, wrong-key fail-closed
  5. Test auxiliary orchestrators (§5.3): run-cd-deploy.sh, verify-live-server.sh, run-vmware-matrix.sh
  6. Run 7-step idempotency & rollback stress protocol (§6):
     - Seed preexisting UFW rules (${SEED_APP_TCP_PORT}/tcp '${SEED_APP_COMMENT}', ${SEED_WG_UDP_PORT}/udp '${SEED_WG_COMMENT}') & custom TLS cert/key
     - Run 1 (full deploy) -> capture state-run1.txt
     - Run 2 (repeat full deploy) -> capture state-run2.txt (diff == empty)
     - Run 3 (isolated --phase 1..6) -> capture state-run3.txt (diff == empty)
     - Reboot & verify-live-server.sh -> capture state-post-reboot.txt
     - Revert snapshot, run full setup.sh with UFW disabled & ssh.socket enabled, run --rollback twice -> capture state-post-rollback.txt
  7. Generate SHA256SUMS over commands.log, stdout/stderr logs, and state snapshots
EOF
}

format_cmd_for_log() {
    local out=""
    local arg
    for arg in "$@"; do
        out+="$(printf '%q ' "${arg}")"
    done
    printf '%s' "${out% }"
}

record_command_log() {
    local target_dir="$1"
    local test_id="$2"
    local expected_mode="$3"
    local start_ts="$4"
    local end_ts="$5"
    local exit_code="$6"
    local cmd_str="$7"
    local status_label="PASS"
    if [[ "${expected_mode}" == "ok" && "${exit_code}" -ne 0 ]]; then
        status_label="FAIL"
    elif [[ "${expected_mode}" == "fail" && "${exit_code}" -eq 0 ]]; then
        status_label="FAIL"
    fi

    local entry
    entry="$(printf '[%s -> %s] %s id=%s expect=%s exit=%d cmd=%s' \
        "${start_ts}" "${end_ts}" "${status_label}" "${test_id}" "${expected_mode}" "${exit_code}" "${cmd_str}")"
    printf '%s\n' "${entry}" >> "${target_dir}/commands.log"
    if [[ -n "${MASTER_COMMANDS_LOG}" ]]; then
        printf '%s\n' "${entry}" >> "${MASTER_COMMANDS_LOG}"
    fi
}

run_logged_cmd() {
    local target_dir="$1"
    local test_id="$2"
    local expected_mode="$3"
    shift 3

    local stdout_log="${target_dir}/${test_id}.stdout.log"
    local stderr_log="${target_dir}/${test_id}.stderr.log"
    local start_ts end_ts rc=0 cmd_str
    cmd_str="$(format_cmd_for_log "$@")"
    start_ts="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"

    "$@" > "${stdout_log}" 2> "${stderr_log}" || rc=$?

    end_ts="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    record_command_log "${target_dir}" "${test_id}" "${expected_mode}" "${start_ts}" "${end_ts}" "${rc}" "${cmd_str}"

    TOTAL_ASSERTIONS=$((TOTAL_ASSERTIONS + 1))
    if [[ "${expected_mode}" == "ok" ]]; then
        if ((rc == 0)); then
            PASSED_ASSERTIONS=$((PASSED_ASSERTIONS + 1))
            log_success "[PASS] ${test_id} (exit=0)"
            return 0
        fi
        FAILED_ASSERTIONS=$((FAILED_ASSERTIONS + 1))
        log_error "[FAIL] ${test_id} (expected exit=0, got ${rc}; see ${stderr_log})"
        return 1
    else
        if ((rc != 0)); then
            PASSED_ASSERTIONS=$((PASSED_ASSERTIONS + 1))
            log_success "[PASS] ${test_id} (expected non-zero, got exit=${rc})"
            return 0
        fi
        FAILED_ASSERTIONS=$((FAILED_ASSERTIONS + 1))
        log_error "[FAIL] ${test_id} (expected non-zero exit, got 0; see ${stdout_log})"
        return 1
    fi
}

pin_vm_host_key() {
    local clone_name="$1"
    local target_ip="$2"
    local target_port="$3"
    if [[ -z "${ACTIVE_KNOWN_HOSTS}" ]]; then
        ACTIVE_KNOWN_HOSTS="$(mktemp /tmp/vmware-flags-kh.XXXXXX)"
        chmod "${PERM_SECURE_CONFIG}" "${ACTIVE_KNOWN_HOSTS}"
    fi
    local scanned=""
    local attempt
    for attempt in 1 2 3; do
        scanned="$(timeout "${CONNECT_TIMEOUT_SEC}s" ssh-keyscan -T 5 -t ed25519 -p "${target_port}" "${target_ip}" < /dev/null 2> /dev/null || true)"
        if [[ -n "${scanned}" ]]; then
            break
        fi
        log_warn "ssh-keyscan attempt ${attempt}/3 returned empty for ${target_ip}:${target_port}; retrying..."
        sleep "${SLEEP_STEP_SEC}"
    done
    if [[ -z "${scanned}" ]]; then
        log_error "Failed to scan SSH host key for ${target_ip}:${target_port} on '${clone_name}'."
        return 1
    fi
    printf '%s\n' "${scanned}" > "${ACTIVE_KNOWN_HOSTS}"
    chmod "${PERM_SECURE_CONFIG}" "${ACTIVE_KNOWN_HOSTS}"
}

guest_ssh_exec() {
    local host="$1"
    local port="$2"
    local user="$3"
    local auth_mode="$4" # password | key
    local secret_or_key="$5"
    local remote_cmd="$6"

    local ssh_opts=(
        -o "StrictHostKeyChecking=yes"
        -o "UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ControlMaster=no"
        -o "ControlPath=none"
        -o "LogLevel=ERROR"
        -p "${port}"
    )

    if [[ "${auth_mode}" == "password" ]]; then
        if ! command -v sshpass > /dev/null 2>&1; then
            log_fatal "sshpass is required for password-authenticated VMware guests."
        fi
        SSHPASS="${secret_or_key}" timeout "${MAX_REMOTE_CMD_TIMEOUT_SEC}s" \
            sshpass -e ssh "${ssh_opts[@]}" -o "PreferredAuthentications=password" -o "PubkeyAuthentication=no" \
            "${user}@${host}" -- "${remote_cmd}"
    else
        ssh_opts+=(-o "BatchMode=yes" -o "IdentitiesOnly=yes" -i "${secret_or_key}")
        timeout "${MAX_REMOTE_CMD_TIMEOUT_SEC}s" \
            ssh "${ssh_opts[@]}" "${user}@${host}" -- "${remote_cmd}"
    fi
}

guest_ssh_privileged() {
    local host="$1"
    local port="$2"
    local user="$3"
    local auth_mode="$4"
    local secret_or_key="$5"
    local priv_esc="$6"
    local sudo_pw="$7"
    local remote_cmd="$8"

    if [[ "${user}" == "root" || "${priv_esc}" == "none" ]]; then
        guest_ssh_exec "${host}" "${port}" "${user}" "${auth_mode}" "${secret_or_key}" "${remote_cmd}"
    elif [[ "${priv_esc}" == "sudo_nopasswd" ]]; then
        guest_ssh_exec "${host}" "${port}" "${user}" "${auth_mode}" "${secret_or_key}" "sudo -n -- sh -c $(printf '%q' "${remote_cmd}")"
    else
        local ssh_opts=(
            -o "StrictHostKeyChecking=yes"
            -o "UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
            -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
            -o "ControlMaster=no"
            -o "ControlPath=none"
            -o "LogLevel=ERROR"
            -p "${port}"
        )
        local wrapped_cmd
        wrapped_cmd="sudo -S -p '' -- sh -c $(printf '%q' "${remote_cmd}")"
        if [[ "${auth_mode}" == "password" ]]; then
            SSHPASS="${secret_or_key}" timeout "${MAX_REMOTE_CMD_TIMEOUT_SEC}s" \
                sshpass -e ssh "${ssh_opts[@]}" -o "PreferredAuthentications=password" -o "PubkeyAuthentication=no" \
                "${user}@${host}" -- "${wrapped_cmd}" <<< "${sudo_pw}"
        else
            ssh_opts+=(-o "BatchMode=yes" -o "IdentitiesOnly=yes" -i "${secret_or_key}")
            timeout "${MAX_REMOTE_CMD_TIMEOUT_SEC}s" \
                ssh "${ssh_opts[@]}" "${user}@${host}" -- "${wrapped_cmd}" <<< "${sudo_pw}"
        fi
    fi
}

upload_repo_bundle_to_guest() {
    local host="$1"
    local port="$2"
    local user="$3"
    local auth_mode="$4"
    local secret_or_key="$5"
    local local_bundle="$6"

    "${_VERIFY_FLAGS_DIR}/build-release-bundle.sh" --output "${local_bundle}" > /dev/null
    chmod "${PERM_SECURE_CONFIG}" "${local_bundle}"

    local scp_opts=(
        -o "StrictHostKeyChecking=yes"
        -o "UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ControlMaster=no"
        -o "ControlPath=none"
        -o "LogLevel=ERROR"
        -P "${port}"
    )

    guest_ssh_exec "${host}" "${port}" "${user}" "${auth_mode}" "${secret_or_key}" \
        "rm -rf $(printf '%q' "${REMOTE_STAGE_DIR}") $(printf '%q' "${REMOTE_CONF_DIR}") && mkdir -p $(printf '%q' "${REMOTE_STAGE_DIR}") $(printf '%q' "${REMOTE_CONF_DIR}")"

    if [[ "${auth_mode}" == "password" ]]; then
        SSHPASS="${secret_or_key}" timeout "${DEPLOY_UPLOAD_TIMEOUT_SEC}s" \
            sshpass -e scp "${scp_opts[@]}" -o "PreferredAuthentications=password" -o "PubkeyAuthentication=no" \
            "${local_bundle}" "${user}@${host}:${REMOTE_STAGE_DIR}/bundle.tar.gz"
    else
        scp_opts+=(-o "BatchMode=yes" -o "IdentitiesOnly=yes" -i "${secret_or_key}")
        timeout "${DEPLOY_UPLOAD_TIMEOUT_SEC}s" \
            scp "${scp_opts[@]}" "${local_bundle}" "${user}@${host}:${REMOTE_STAGE_DIR}/bundle.tar.gz"
    fi

    guest_ssh_exec "${host}" "${port}" "${user}" "${auth_mode}" "${secret_or_key}" \
        "tar -xzf $(printf '%q' "${REMOTE_STAGE_DIR}/bundle.tar.gz") -C $(printf '%q' "${REMOTE_STAGE_DIR}") && rm -f $(printf '%q' "${REMOTE_STAGE_DIR}/bundle.tar.gz")"
}

upload_file_to_guest() {
    local host="$1"
    local port="$2"
    local user="$3"
    local auth_mode="$4"
    local secret_or_key="$5"
    local local_file="$6"
    local remote_path="$7"

    local scp_opts=(
        -o "StrictHostKeyChecking=yes"
        -o "UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ControlMaster=no"
        -o "ControlPath=none"
        -o "LogLevel=ERROR"
        -P "${port}"
    )

    if [[ "${auth_mode}" == "password" ]]; then
        SSHPASS="${secret_or_key}" timeout "${DEPLOY_UPLOAD_TIMEOUT_SEC}s" \
            sshpass -e scp "${scp_opts[@]}" -o "PreferredAuthentications=password" -o "PubkeyAuthentication=no" \
            "${local_file}" "${user}@${host}:${remote_path}"
    else
        scp_opts+=(-o "BatchMode=yes" -o "IdentitiesOnly=yes" -i "${secret_or_key}")
        timeout "${DEPLOY_UPLOAD_TIMEOUT_SEC}s" \
            scp "${scp_opts[@]}" "${local_file}" "${user}@${host}:${remote_path}"
    fi
}

render_conf() {
    local out_file="$1"
    shift
    local gen_args=(--output "${out_file}")
    local kv
    for kv in "$@"; do
        gen_args+=(--set "${kv}")
    done
    "${_VERIFY_FLAGS_DIR}/generate-test-conf.sh" "${gen_args[@]}" > /dev/null
    chmod "${PERM_SECURE_CONFIG}" "${out_file}"
}

capture_guest_state() {
    local out_file="$1"
    local host="$2"
    local port="$3"
    local user="$4"
    local auth_mode="$5"
    local secret_or_key="$6"
    local priv_esc="$7"
    local sudo_pw="$8"
    local custom_cert="$9"
    local restic_repo="${10}"

    local q_cert q_repo
    q_cert="$(printf '%q' "${custom_cert}")"
    q_repo="$(printf '%q' "${restic_repo}")"

    local state_cmd
    state_cmd="
echo '=== HOSTNAME ==='
hostnamectl --static 2>/dev/null || hostname
echo '=== TIMEZONE ==='
timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || true
echo '=== UFW_STATUS ==='
ufw status numbered 2>/dev/null | sed -E 's/[[:space:]]+/ /g; s/^ //' || echo 'ufw-unavailable'
echo '=== SSHD_T ==='
sshd -T 2>/dev/null | sort || echo 'sshd-unavailable'
echo '=== UNITS_ACTIVE ==='
for u in ssh ufw fail2ban dnscrypt-proxy nginx auditd systemd-journald restic-backup.timer ssh.socket apport.service; do
    printf '%s=%s\n' \"\$u\" \"\$(systemctl is-active \"\$u\" 2>/dev/null || true)\"
done
echo '=== UNITS_ENABLED ==='
for u in ssh.socket apport.service; do
    printf '%s=%s\n' \"\$u\" \"\$(systemctl is-enabled \"\$u\" 2>/dev/null | head -n1 || true)\"
done
echo '=== TIMERS ==='
printf 'restic-backup.timer.enabled=%s\n' \"\$(systemctl is-enabled restic-backup.timer 2>/dev/null | head -n1 || true)\"
printf 'restic-backup.timer.active=%s\n' \"\$(systemctl is-active restic-backup.timer 2>/dev/null || true)\"
echo '=== CONFIG_SHA256 ==='
for f in /etc/ssh/sshd_config.d/00-hardening.conf /etc/fail2ban/jail.local /etc/nginx/snippets/security-headers.conf /etc/dnscrypt-proxy/dnscrypt-proxy.toml /usr/local/bin/restic-backup.sh; do
    if [ -f \"\$f\" ]; then sha256sum \"\$f\"; else printf 'ABSENT %s\n' \"\$f\"; fi
done
echo '=== TLS_CERTS ==='
for c in ${q_cert} ${DEFAULT_SSL_CERT_PATH}; do
    if [ -f \"\$c\" ]; then
        printf '%s=' \"\$c\"
        openssl x509 -in \"\$c\" -noout -fingerprint -sha256 2>/dev/null || echo 'invalid'
    fi
done
echo '=== RESTIC_SELF_CHECK ==='
if [ -s /etc/restic/password ] && command -v restic >/dev/null 2>&1; then
    RESTIC_PASSWORD_FILE=/etc/restic/password restic -r ${q_repo} ls latest 2>/dev/null | grep -F ${q_repo} | wc -l | tr -d '[:space:]' || echo '0'
else
    echo 'restic-unconfigured'
fi
echo '=== HOSTS ==='
grep -Ev '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null || true
echo '=== RESOLV_CONF ==='
if [ -L /etc/resolv.conf ]; then printf 'SYMLINK->%s\n' \"\$(readlink /etc/resolv.conf)\"; fi
cat /etc/resolv.conf 2>/dev/null || true
echo '=== SWAPFILE ==='
if [ -e /swapfile ]; then echo '/swapfile=present'; else echo '/swapfile=absent'; fi
swapon --show=NAME 2>/dev/null | grep -Fx '/swapfile' || echo 'swapfile-inactive'
"

    guest_ssh_privileged "${host}" "${port}" "${user}" "${auth_mode}" "${secret_or_key}" "${priv_esc}" "${sudo_pw}" "${state_cmd}" > "${out_file}"
}

generate_sha256sums() {
    local dir="$1"
    (
        cd "${dir}"
        find . -type f ! -name 'SHA256SUMS' | sort | xargs -r sha256sum > SHA256SUMS
    )
}

wait_and_pin_vm() {
    local clone_name="$1"
    local clone_vmx="$2"
    local host_ip="$3"
    local nat_ip="$4"
    local ssh_port="$5"

    local active_ip=""
    active_ip="$(vm_wait_ssh "${RESOLVED_VMRUN}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}" "${ssh_port}" "${VMWARE_NETWORK_MODE}" "${VMWARE_BOOT_TIMEOUT_SEC}")"
    pin_vm_host_key "${clone_name}" "${active_ip}" "${ssh_port}"
    printf '%s' "${active_ip}"
}

reset_and_boot_clean_vm() {
    local template_name="$1"
    local template_vmx="$2"
    local clone_name="$3"
    local clone_vmx="$4"
    local host_ip="$5"
    local nat_ip="$6"

    vm_prepare_clean_clone "${RESOLVED_VMRUN}" "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "snapshot" "${VMWARE_BASELINE_SNAPSHOT}"
    vm_start_nogui "${RESOLVED_VMRUN}" "${clone_name}" "${clone_vmx}"
    ACTIVE_CLONE_NAME="${clone_name}"
    ACTIVE_CLONE_VMX="${clone_vmx}"
    wait_and_pin_vm "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}" "${PORT_SSH_DEFAULT}"
}

run_target_suite() {
    local entry="$1"
    local os_id template_name clone_name init_user init_pass host_ip nat_ip priv_esc
    IFS='|' read -r os_id template_name clone_name init_user init_pass host_ip nat_ip priv_esc <<< "${entry}"

    assert_clone_vm_name "${clone_name}"

    local target_dir="${LOG_DIR}/${os_id}"
    mkdir -p "${target_dir}"
    chmod "${PERM_BACKUP_DIR}" "${target_dir}"
    : > "${target_dir}/commands.log"
    chmod "${PERM_SECURE_CONFIG}" "${target_dir}/commands.log"

    local template_vmx clone_vmx
    template_vmx="$(build_vmx_win_path "${VMWARE_VM_ROOT_WIN}" "${template_name}")"
    clone_vmx="$(build_vmx_win_path "${VMWARE_VM_ROOT_WIN}" "${clone_name}")"

    local post_admin_user="${VMWARE_TARGET_ADMIN_USER}"
    local allow_pwless_sudo="${DEFAULT_ALLOW_PASSWORDLESS_SUDO}"
    if [[ "${init_user}" != "root" ]]; then
        post_admin_user="${init_user}"
    else
        allow_pwless_sudo="true"
    fi
    local privkey_path="${VMWARE_TARGET_ADMIN_PUBKEY_FILE%.pub}"
    privkey_path="${privkey_path/#\~/${HOME}}"
    local verify_priv_esc="${priv_esc}"
    if [[ "${verify_priv_esc}" == "none" ]]; then
        verify_priv_esc="sudo_nopasswd"
    fi

    local work_tmp
    work_tmp="$(mktemp -d /tmp/lhs-verify-flags-work.XXXXXX)"
    chmod "${PERM_BACKUP_DIR}" "${work_tmp}"
    ACTIVE_EXTRA_TMP_FILES+=("${work_tmp}")

    local bundle_tar="${work_tmp}/bundle.tar.gz"
    local base_conf="${work_tmp}/base.conf"
    local bad_admin_conf="${work_tmp}/bad-admin.conf"
    local strict_reset_conf="${work_tmp}/strict-reset.conf"
    local bad_ssl_conf="${work_tmp}/bad-ssl.conf"
    local bad_pw_conf="${work_tmp}/bad-pw.conf"
    local verify_conf="${work_tmp}/verify.conf"
    local wrong_key_conf="${work_tmp}/wrong-key.conf"
    local bogus_key="${work_tmp}/bogus_ed25519"
    local idem_conf="${work_tmp}/idem.conf"
    local idem_verify_conf="${work_tmp}/idem-verify.conf"
    local rb_conf="${work_tmp}/rollback.conf"
    local restic_pw
    restic_pw="$(head -c "${SEED_RESTIC_PASS_MIN_LEN}" /dev/urandom | od -An -tx1 | tr -d ' \n')"

    ssh-keygen -t ed25519 -N "" -f "${bogus_key}" > /dev/null 2>&1
    chmod "${PERM_SECURE_CONFIG}" "${bogus_key}"

    log_info "============================================================"
    log_info "WP-12 Verification Target: ${os_id} (clone: ${clone_name})"
    log_info "Evidence dir: ${target_dir}"
    log_info "============================================================"

    # ------------------------------------------------------------------
    # PHASE A (§5.1): setup.sh CLI Flag Matrix on clean-baseline guest
    # ------------------------------------------------------------------
    log_info "[${os_id}] Phase A: setup.sh CLI flag matrix (§5.1)..."
    local active_ip
    active_ip="$(reset_and_boot_clean_vm "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}")"
    local ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"

    capture_guest_state "${target_dir}/state-before.txt" "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${DEFAULT_RESTIC_REPOSITORY}"

    upload_repo_bundle_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${bundle_tar}"

    render_conf "${base_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PASSWORD=${init_pass}" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${VMWARE_TARGET_ADMIN_USER}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"

    local remote_base_conf="${REMOTE_CONF_DIR}/base.conf"
    render_conf "${bad_admin_conf}" "TARGET_ADMIN_USER=root" "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}"
    render_conf "${strict_reset_conf}" "UFW_MODE=strict-reset" "UFW_ALLOW_DESTRUCTIVE_RESET=false" "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}"
    render_conf "${bad_ssl_conf}" \
        "TARGET_ADMIN_USER=${VMWARE_TARGET_ADMIN_USER}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "SSL_CERT_PATH=/etc/ssl/nonexistent/missing.crt" \
        "SSL_KEY_PATH=/etc/ssl/nonexistent/missing.key"

    local guest_pubkey_content
    guest_pubkey_content="$(< "${VMWARE_TARGET_ADMIN_PUBKEY_FILE/#\~/${HOME}}")"
    local guest_pubkey_path="${work_tmp}/admin.pub"
    printf '%s\n' "${guest_pubkey_content}" > "${guest_pubkey_path}"
    chmod "${PERM_PUBLIC_CONFIG}" "${guest_pubkey_path}"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${guest_pubkey_path}" "${REMOTE_CONF_DIR}/admin.pub"

    # Point guest config to uploaded public key path
    local guest_base_conf="${work_tmp}/guest-base.conf"
    local guest_strict_conf="${work_tmp}/guest-strict.conf"
    local guest_bad_ssl_conf="${work_tmp}/guest-bad-ssl.conf"
    render_conf "${guest_base_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${REMOTE_CONF_DIR}/admin.pub" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}"
    render_conf "${guest_strict_conf}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${REMOTE_CONF_DIR}/admin.pub" \
        "UFW_MODE=strict-reset" \
        "UFW_ALLOW_DESTRUCTIVE_RESET=false"
    render_conf "${guest_bad_ssl_conf}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${REMOTE_CONF_DIR}/admin.pub" \
        "SSL_CERT_PATH=/etc/ssl/nonexistent/missing.crt" \
        "SSL_KEY_PATH=/etc/ssl/nonexistent/missing.key"

    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${guest_base_conf}" "${remote_base_conf}"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${bad_admin_conf}" "${REMOTE_CONF_DIR}/bad-admin.conf"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${guest_strict_conf}" "${REMOTE_CONF_DIR}/strict-reset.conf"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${guest_bad_ssl_conf}" "${REMOTE_CONF_DIR}/bad-ssl.conf"
    guest_ssh_exec "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" \
        "chmod ${PERM_SECURE_CONFIG} ${REMOTE_CONF_DIR}/*.conf && cp ${remote_base_conf} ${REMOTE_CONF_DIR}/insecure.conf && chmod ${PERM_PUBLIC_CONFIG} ${REMOTE_CONF_DIR}/insecure.conf"

    run_logged_cmd "${target_dir}" "setup_help_short" "ok" guest_ssh_exec "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh -h" || true
    run_logged_cmd "${target_dir}" "setup_help_long" "ok" guest_ssh_exec "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --help" || true

    # Capture pre-dry-run SHA-256 checksums of /etc/ssh, /etc/ufw, /etc/resolv.conf
    local dry_before dry_after
    dry_before="$(guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "find /etc/ssh /etc/ufw /etc/resolv.conf -type f 2>/dev/null | sort | xargs -r sha256sum")"
    run_logged_cmd "${target_dir}" "setup_dry_run" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --dry-run" || true
    dry_after="$(guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "find /etc/ssh /etc/ufw /etc/resolv.conf -type f 2>/dev/null | sort | xargs -r sha256sum")"
    TOTAL_ASSERTIONS=$((TOTAL_ASSERTIONS + 1))
    if [[ "${dry_before}" == "${dry_after}" ]]; then
        PASSED_ASSERTIONS=$((PASSED_ASSERTIONS + 1))
        log_success "[PASS] setup_dry_run_no_mutation (checksums identical)"
    else
        FAILED_ASSERTIONS=$((FAILED_ASSERTIONS + 1))
        log_error "[FAIL] setup_dry_run_no_mutation (system files modified during --dry-run)"
    fi

    run_logged_cmd "${target_dir}" "setup_dry_run_bad_conf" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/bad-admin.conf --dry-run" || true
    run_logged_cmd "${target_dir}" "setup_missing_conf" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/missing.conf" || true
    run_logged_cmd "${target_dir}" "setup_invalid_admin_root" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/bad-admin.conf" || true
    run_logged_cmd "${target_dir}" "setup_insecure_conf_mode" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/insecure.conf" || true
    run_logged_cmd "${target_dir}" "setup_phase_low" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase ${TEST_PHASE_OUT_OF_RANGE_LOW}" || true
    run_logged_cmd "${target_dir}" "setup_phase_high" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase ${TEST_PHASE_OUT_OF_RANGE_HIGH}" || true
    run_logged_cmd "${target_dir}" "setup_phase_alpha" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase abc" || true
    run_logged_cmd "${target_dir}" "setup_unknown_flag" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --bogus-flag" || true
    run_logged_cmd "${target_dir}" "setup_mutex_phase_verify" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --phase 1 --verify" || true
    run_logged_cmd "${target_dir}" "setup_mutex_phase_rollback" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --phase 1 --rollback /tmp" || true
    run_logged_cmd "${target_dir}" "setup_mutex_verify_rollback" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --verify --rollback /tmp" || true
    run_logged_cmd "${target_dir}" "setup_rollback_missing_dir" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --rollback /var/backups/nonexistent-dir" || true
    run_logged_cmd "${target_dir}" "setup_rollback_traversal" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --rollback /var/backups/../etc" || true
    run_logged_cmd "${target_dir}" "setup_rollback_injection" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --rollback '/var/backups/x;id'" || true
    run_logged_cmd "${target_dir}" "setup_strict_reset_guard" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/strict-reset.conf --phase 3" || true
    run_logged_cmd "${target_dir}" "setup_bad_ssl_path" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/bad-ssl.conf --phase 5" || true
    run_logged_cmd "${target_dir}" "setup_verify_unhardened" "fail" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --verify" || true

    # Execute individual phases 1..6 sequentially on guest (Phase 1 & 2 are gating prerequisites)
    run_logged_cmd "${target_dir}" "setup_phase_1" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 1"
    run_logged_cmd "${target_dir}" "setup_phase_2" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 2"
    pin_vm_host_key "${clone_name}" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}"
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    run_logged_cmd "${target_dir}" "setup_phase_3" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 3" || true
    run_logged_cmd "${target_dir}" "setup_phase_4" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 4" || true
    run_logged_cmd "${target_dir}" "setup_phase_5" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 5" || true
    run_logged_cmd "${target_dir}" "setup_phase_6" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --phase 6" || true
    run_logged_cmd "${target_dir}" "setup_verify_hardened" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${remote_base_conf} --verify" || true

    # ------------------------------------------------------------------
    # PHASE B (§5.2): deploy.sh CLI Flag Matrix on clean-baseline guest
    # ------------------------------------------------------------------
    log_info "[${os_id}] Phase B: deploy.sh CLI flag matrix (§5.2)..."
    active_ip="$(reset_and_boot_clean_vm "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}")"
    ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"

    render_conf "${base_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PASSWORD=${init_pass}" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${VMWARE_TARGET_ADMIN_USER}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"
    render_conf "${bad_pw_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PASSWORD=invalid-password-for-negative-test" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "SUDO_PASSWORD=invalid-password-for-negative-test" \
        "TARGET_ADMIN_USER=${VMWARE_TARGET_ADMIN_USER}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"

    run_logged_cmd "${target_dir}" "deploy_help_short" "ok" "${REPO_ROOT}/deploy.sh" -h || true
    run_logged_cmd "${target_dir}" "deploy_help_long" "ok" "${REPO_ROOT}/deploy.sh" --help || true
    run_logged_cmd "${target_dir}" "deploy_mutex_phase_verify" "fail" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --phase 2 --verify || true
    run_logged_cmd "${target_dir}" "deploy_phase_invalid" "fail" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --phase "${TEST_DEPLOY_PHASE_INVALID}" || true
    run_logged_cmd "${target_dir}" "deploy_rollback_injection_semi" "fail" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --rollback '/var/backups/x;id' || true
    # shellcheck disable=SC2016
    run_logged_cmd "${target_dir}" "deploy_rollback_injection_cmdsub" "fail" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --rollback '/var/backups/$(id)' || true
    run_logged_cmd "${target_dir}" "deploy_dry_run" "ok" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --dry-run || true
    run_logged_cmd "${target_dir}" "deploy_dry_run_bad_creds" "fail" "${REPO_ROOT}/deploy.sh" --config "${bad_pw_conf}" --dry-run || true

    run_logged_cmd "${target_dir}" "deploy_full_reset_host_keys" "ok" "${REPO_ROOT}/deploy.sh" --config "${base_conf}" --reset-host-keys

    pin_vm_host_key "${clone_name}" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}"
    ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
    render_conf "${verify_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "SSH_USER=${post_admin_user}" \
        "INITIAL_AUTH_METHOD=key" \
        "INITIAL_SSH_KEY_PATH=${privkey_path}" \
        "INITIAL_PRIVILEGE_ESCALATION=${verify_priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"

    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    run_logged_cmd "${target_dir}" "deploy_verify" "ok" "${REPO_ROOT}/deploy.sh" --config "${verify_conf}" --verify || true

    local p
    for p in 1 2 3 4 5 6; do
        run_logged_cmd "${target_dir}" "deploy_phase_${p}" "ok" "${REPO_ROOT}/deploy.sh" --config "${verify_conf}" --phase "${p}" || true
    done

    render_conf "${wrong_key_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${post_admin_user}" \
        "SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "SSH_USER=${post_admin_user}" \
        "INITIAL_AUTH_METHOD=key" \
        "INITIAL_SSH_KEY_PATH=${bogus_key}" \
        "INITIAL_PRIVILEGE_ESCALATION=${verify_priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"
    run_logged_cmd "${target_dir}" "deploy_wrong_key_fail_closed" "fail" "${REPO_ROOT}/deploy.sh" --config "${wrong_key_conf}" --phase 2 || true
    TOTAL_ASSERTIONS=$((TOTAL_ASSERTIONS + 1))
    if grep -q "completed successfully!" "${target_dir}/deploy_wrong_key_fail_closed.stdout.log" "${target_dir}/deploy_wrong_key_fail_closed.stderr.log" 2> /dev/null; then
        FAILED_ASSERTIONS=$((FAILED_ASSERTIONS + 1))
        log_error "[FAIL] deploy_wrong_key_no_false_success (printed 'completed successfully!')"
    else
        PASSED_ASSERTIONS=$((PASSED_ASSERTIONS + 1))
        log_success "[PASS] deploy_wrong_key_no_false_success"
    fi

    # --local --dry-run and --local --verify executed directly on guest
    upload_repo_bundle_to_guest "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${bundle_tar}"
    upload_file_to_guest "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${guest_pubkey_path}" "${REMOTE_CONF_DIR}/admin.pub"
    upload_file_to_guest "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${guest_base_conf}" "${remote_base_conf}"
    guest_ssh_exec "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "chmod ${PERM_SECURE_CONFIG} ${remote_base_conf}"
    run_logged_cmd "${target_dir}" "deploy_local_dry_run" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./deploy.sh --local --config ${remote_base_conf} --dry-run" || true
    run_logged_cmd "${target_dir}" "deploy_local_verify" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./deploy.sh --local --config ${remote_base_conf} --verify" || true

    # ------------------------------------------------------------------
    # PHASE C (§5.3): Auxiliary orchestrators
    # ------------------------------------------------------------------
    log_info "[${os_id}] Phase C: Auxiliary orchestrators (§5.3)..."
    run_logged_cmd "${target_dir}" "cd_deploy_help" "ok" "${_VERIFY_FLAGS_DIR}/run-cd-deploy.sh" --help || true
    run_logged_cmd "${target_dir}" "cd_deploy_dry_run" "ok" "${_VERIFY_FLAGS_DIR}/run-cd-deploy.sh" --config "${verify_conf}" --dry-run || true
    run_logged_cmd "${target_dir}" "cd_deploy_skip_gatekeeper_reject" "fail" "${_VERIFY_FLAGS_DIR}/run-cd-deploy.sh" --config "${verify_conf}" --skip-gatekeeper || true
    run_logged_cmd "${target_dir}" "verify_live_help" "ok" "${_VERIFY_FLAGS_DIR}/verify-live-server.sh" --help || true
    run_logged_cmd "${target_dir}" "verify_live_dry_run" "ok" "${_VERIFY_FLAGS_DIR}/verify-live-server.sh" --config "${verify_conf}" --dry-run || true
    run_logged_cmd "${target_dir}" "verify_live_real" "ok" "${_VERIFY_FLAGS_DIR}/verify-live-server.sh" --config "${verify_conf}" || true
    run_logged_cmd "${target_dir}" "vmware_matrix_help" "ok" "${_VERIFY_FLAGS_DIR}/run-vmware-matrix.sh" --help || true
    run_logged_cmd "${target_dir}" "vmware_matrix_dry_run" "ok" "${_VERIFY_FLAGS_DIR}/run-vmware-matrix.sh" --config "${CONF_FILE}" --target "${os_id}" --dry-run || true

    # ------------------------------------------------------------------
    # PHASE D (§6): 7-Step Idempotency & Rollback Stress Protocol
    # ------------------------------------------------------------------
    log_info "[${os_id}] Phase D: 7-step idempotency & rollback stress protocol (§6)..."
    active_ip="$(reset_and_boot_clean_vm "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}")"
    ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"

    # Step 1: Seed pre-existing user workload (UFW rules + custom TLS cert/key)
    local seed_cmd
    seed_cmd="
ufw allow ${SEED_APP_TCP_PORT}/tcp comment '${SEED_APP_COMMENT}' >/dev/null 2>&1 || true
ufw allow ${SEED_WG_UDP_PORT}/udp comment '${SEED_WG_COMMENT}' >/dev/null 2>&1 || true
mkdir -p ${SEED_CUSTOM_CERT_DIR}
openssl req -x509 -nodes -days ${SSL_SELFSIGNED_DAYS} -newkey ${SSL_SELFSIGNED_KEYSPEC} \
    -keyout ${SEED_CUSTOM_KEY_PATH} -out ${SEED_CUSTOM_CERT_PATH} \
    -subj '/CN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}/O=LabSeed/C=US' >/dev/null 2>&1
chmod ${PERM_SECURE_CONFIG} ${SEED_CUSTOM_KEY_PATH}
chmod ${PERM_PUBLIC_CONFIG} ${SEED_CUSTOM_CERT_PATH}
"
    run_logged_cmd "${target_dir}" "idem_step1_seed" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "${seed_cmd}"

    render_conf "${idem_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PASSWORD=${init_pass}" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${VMWARE_TARGET_ADMIN_USER}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSL_CERT_PATH=${SEED_CUSTOM_CERT_PATH}" \
        "SSL_KEY_PATH=${SEED_CUSTOM_KEY_PATH}" \
        "RESTIC_REPOSITORY=${SEED_RESTIC_BACKUP_REPO}" \
        "RESTIC_PASSWORD=${restic_pw}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"

    # Step 2: Run 1 (Clean Provisioning)
    run_logged_cmd "${target_dir}" "idem_step2_run1" "ok" "${REPO_ROOT}/deploy.sh" --config "${idem_conf}" --reset-host-keys
    pin_vm_host_key "${clone_name}" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}"
    ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
    render_conf "${idem_verify_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "SSH_USER=${post_admin_user}" \
        "INITIAL_AUTH_METHOD=key" \
        "INITIAL_SSH_KEY_PATH=${privkey_path}" \
        "INITIAL_PRIVILEGE_ESCALATION=${verify_priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSL_CERT_PATH=${SEED_CUSTOM_CERT_PATH}" \
        "SSL_KEY_PATH=${SEED_CUSTOM_KEY_PATH}" \
        "RESTIC_REPOSITORY=${SEED_RESTIC_BACKUP_REPO}" \
        "RESTIC_PASSWORD=${restic_pw}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"

    capture_guest_state "${target_dir}/state-run1.txt" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${SEED_RESTIC_BACKUP_REPO}"

    # Step 3: Run 2 (Immediate Repeat)
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    run_logged_cmd "${target_dir}" "idem_step3_run2" "ok" "${REPO_ROOT}/deploy.sh" --config "${idem_verify_conf}" || true
    capture_guest_state "${target_dir}/state-run2.txt" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${SEED_RESTIC_BACKUP_REPO}"

    # Step 4: Run 3 (Isolated Phase Re-Runs 1..6)
    for p in 1 2 3 4 5 6; do
        run_logged_cmd "${target_dir}" "idem_step4_phase_${p}" "ok" "${REPO_ROOT}/deploy.sh" --config "${idem_verify_conf}" --phase "${p}" || true
    done
    capture_guest_state "${target_dir}/state-run3.txt" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${SEED_RESTIC_BACKUP_REPO}"

    # Step 5: Reboot Persistence
    vm_stop_clean "${RESOLVED_VMRUN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
    vm_start_nogui "${RESOLVED_VMRUN}" "${clone_name}" "${clone_vmx}"
    active_ip="$(wait_and_pin_vm "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}" "${VMWARE_TARGET_SSH_PORT}")"
    ssh_extra="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${ACTIVE_KNOWN_HOSTS}"
    render_conf "${idem_verify_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "SSH_USER=${post_admin_user}" \
        "INITIAL_AUTH_METHOD=key" \
        "INITIAL_SSH_KEY_PATH=${privkey_path}" \
        "INITIAL_PRIVILEGE_ESCALATION=${verify_priv_esc}" \
        "SUDO_PASSWORD=${init_pass}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${VMWARE_TARGET_ADMIN_PUBKEY_FILE}" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}" \
        "SSL_CERT_PATH=${SEED_CUSTOM_CERT_PATH}" \
        "SSL_KEY_PATH=${SEED_CUSTOM_KEY_PATH}" \
        "RESTIC_REPOSITORY=${SEED_RESTIC_BACKUP_REPO}" \
        "RESTIC_PASSWORD=${restic_pw}" \
        "SSH_EXTRA_OPTS=${ssh_extra}"
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    run_logged_cmd "${target_dir}" "idem_step5_verify_live_reboot" "ok" "${_VERIFY_FLAGS_DIR}/verify-live-server.sh" --config "${idem_verify_conf}" || true
    capture_guest_state "${target_dir}/state-post-reboot.txt" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${SEED_RESTIC_BACKUP_REPO}"

    # Step 6: Exact State Diff & Restic Self-Exclusion Assertions
    run_logged_cmd "${target_dir}" "idem_step6_diff_run1_run2" "ok" diff -u "${target_dir}/state-run1.txt" "${target_dir}/state-run2.txt" || true
    run_logged_cmd "${target_dir}" "idem_step6_diff_run2_run3" "ok" diff -u "${target_dir}/state-run2.txt" "${target_dir}/state-run3.txt" || true
    run_logged_cmd "${target_dir}" "idem_step6_keep_preexisting_app" "ok" grep -qF "${SEED_APP_COMMENT}" "${target_dir}/state-run3.txt" || true
    run_logged_cmd "${target_dir}" "idem_step6_keep_preexisting_wg" "ok" grep -qF "${SEED_WG_COMMENT}" "${target_dir}/state-run3.txt" || true
    # shellcheck disable=SC2016
    run_logged_cmd "${target_dir}" "idem_step6_restic_self_clean" "ok" awk '/^=== RESTIC_SELF_CHECK ===$/{getline; exit !($0=="0" || $0=="restic-unconfigured")}' "${target_dir}/state-run3.txt" || true

    # Step 7: Rollback Proof (revert snapshot, disable UFW, enable ssh.socket, run full setup.sh, run --rollback twice)
    active_ip="$(reset_and_boot_clean_vm "${template_name}" "${template_vmx}" "${clone_name}" "${clone_vmx}" "${host_ip}" "${nat_ip}")"
    upload_repo_bundle_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${bundle_tar}"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${guest_pubkey_path}" "${REMOTE_CONF_DIR}/admin.pub"

    render_conf "${rb_conf}" \
        "SERVER_IP=${active_ip}" \
        "INITIAL_USER=${init_user}" \
        "INITIAL_SSH_PORT=${PORT_SSH_DEFAULT}" \
        "INITIAL_AUTH_METHOD=password" \
        "INITIAL_PRIVILEGE_ESCALATION=${priv_esc}" \
        "TARGET_ADMIN_USER=${post_admin_user}" \
        "ALLOW_PASSWORDLESS_SUDO=${allow_pwless_sudo}" \
        "TARGET_ADMIN_SSH_PUBKEY_FILE=${REMOTE_CONF_DIR}/admin.pub" \
        "TARGET_SSH_PORT=${VMWARE_TARGET_SSH_PORT}" \
        "TARGET_HOSTNAME=${clone_name}" \
        "PRIMARY_DOMAIN=${clone_name}.${VMWARE_PRIMARY_DOMAIN_SUFFIX}"
    upload_file_to_guest "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${rb_conf}" "${REMOTE_CONF_DIR}/rollback.conf"
    guest_ssh_exec "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "chmod ${PERM_SECURE_CONFIG} ${REMOTE_CONF_DIR}/rollback.conf"

    guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "ufw --force disable >/dev/null 2>&1 || true; systemctl enable --now ssh.socket >/dev/null 2>&1 || true"
    run_logged_cmd "${target_dir}" "idem_step7_full_setup" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --config ${REMOTE_CONF_DIR}/rollback.conf"

    pin_vm_host_key "${clone_name}" "${active_ip}" "${VMWARE_TARGET_SSH_PORT}"
    local latest_backup_dir
    latest_backup_dir="$(guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "find ${DEFAULT_BACKUP_BASE_DIR} -maxdepth 1 -type d -name 'hardening-*' | sort -V | tail -n1")"

    run_logged_cmd "${target_dir}" "idem_step7_rollback_1" "ok" guest_ssh_privileged "${active_ip}" "${VMWARE_TARGET_SSH_PORT}" "${post_admin_user}" "key" "${privkey_path}" "${verify_priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --rollback $(printf '%q' "${latest_backup_dir}")"
    sleep "${SSH_RATE_LIMIT_COOLDOWN_SEC}"
    pin_vm_host_key "${clone_name}" "${active_ip}" "${PORT_SSH_DEFAULT}"
    run_logged_cmd "${target_dir}" "idem_step7_rollback_2" "ok" guest_ssh_privileged "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "cd ${REMOTE_STAGE_DIR} && ./setup.sh --rollback $(printf '%q' "${latest_backup_dir}")" || true

    capture_guest_state "${target_dir}/state-post-rollback.txt" "${active_ip}" "${PORT_SSH_DEFAULT}" "${init_user}" "password" "${init_pass}" "${priv_esc}" "${init_pass}" "${SEED_CUSTOM_CERT_PATH}" "${DEFAULT_RESTIC_REPOSITORY}"
    run_logged_cmd "${target_dir}" "idem_step7_verify_ufw_inactive" "ok" grep -qE '^Status: inactive$' "${target_dir}/state-post-rollback.txt" || true
    run_logged_cmd "${target_dir}" "idem_step7_verify_ssh_socket_enabled" "ok" grep -qE '^ssh\.socket=enabled' "${target_dir}/state-post-rollback.txt" || true

    vm_stop_clean "${RESOLVED_VMRUN}" "${clone_name}" "${clone_vmx}" "${VMWARE_STOP_TIMEOUT_SEC}"
    ACTIVE_CLONE_NAME=""
    ACTIVE_CLONE_VMX=""

    generate_sha256sums "${target_dir}"
    log_info "[${os_id}] Evidence SHA256SUMS generated at ${target_dir}/SHA256SUMS"
}

main() {
    parse_args "$@"

    if [[ -z "${LOG_DIR}" ]]; then
        local utc_ts
        utc_ts="$(date -u '+%Y%m%dT%H%M%SZ')"
        LOG_DIR="${REPO_ROOT}/logs/vmware-flags/${utc_ts}"
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_info "[DRY-RUN] Previewing VMware CLI flag & idempotency verification suite..."
        local target
        while IFS= read -r target; do
            print_plan_for_target "${target}"
        done < <(resolve_targets)
        log_success "[DRY-RUN] Preview complete (no VMs booted or modified)."
        exit "${EXIT_CODE_SUCCESS}"
    fi

    if [[ ! -f "${CONF_FILE}" ]]; then
        log_fatal "VMware lab config not found: '${CONF_FILE}'. Copy config/vmware-lab.conf.example and configure target clones."
    fi

    # shellcheck source=config/vmware-lab.conf.example
    source "${CONF_FILE}"

    VMRUN_BIN="${VMRUN_BIN:-}"
    VMWARE_VM_ROOT_WIN="${VMWARE_VM_ROOT_WIN:-}"
    VMWARE_NETWORK_MODE="${VMWARE_NETWORK_MODE:-auto}"
    VMWARE_BASELINE_SNAPSHOT="${VMWARE_BASELINE_SNAPSHOT:-clean-baseline}"
    VMWARE_TARGET_ADMIN_USER="${VMWARE_TARGET_ADMIN_USER:-${DEFAULT_ADMIN_USER}}"
    VMWARE_TARGET_SSH_PORT="${VMWARE_TARGET_SSH_PORT:-${PORT_SSH_DEFAULT}}"
    VMWARE_TARGET_ADMIN_PUBKEY_FILE="${VMWARE_TARGET_ADMIN_PUBKEY_FILE:-~/.ssh/id_ed25519.pub}"
    VMWARE_PRIMARY_DOMAIN_SUFFIX="${VMWARE_PRIMARY_DOMAIN_SUFFIX:-lab.example.invalid}"
    VMWARE_BOOT_TIMEOUT_SEC="${VMWARE_BOOT_TIMEOUT_SEC:-180}"
    VMWARE_STOP_TIMEOUT_SEC="${VMWARE_STOP_TIMEOUT_SEC:-60}"

    if [[ -n "${VMRUN_BIN}" && -x "${VMRUN_BIN}" ]]; then
        RESOLVED_VMRUN="${VMRUN_BIN}"
    elif command -v vmrun > /dev/null 2>&1; then
        RESOLVED_VMRUN="$(command -v vmrun)"
    else
        log_fatal "vmrun is not available on PATH or at VMRUN_BIN='${VMRUN_BIN}'. Real VMware execution requires VMware Workstation/Fusion and vmrun."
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

    mkdir -p "${LOG_DIR}"
    chmod "${PERM_BACKUP_DIR}" "${LOG_DIR}"
    MASTER_COMMANDS_LOG="${LOG_DIR}/commands.log"
    : > "${MASTER_COMMANDS_LOG}"
    chmod "${PERM_SECURE_CONFIG}" "${MASTER_COMMANDS_LOG}"

    for entry in "${selected_os[@]}"; do
        run_target_suite "${entry}"
    done

    generate_sha256sums "${LOG_DIR}"
    log_info "WP-12 Summary: ${PASSED_ASSERTIONS}/${TOTAL_ASSERTIONS} passed, ${FAILED_ASSERTIONS} failed (evidence: ${LOG_DIR})."
    if ((FAILED_ASSERTIONS > 0)); then
        exit "${EXIT_CODE_ERROR}"
    fi
    exit "${EXIT_CODE_SUCCESS}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
