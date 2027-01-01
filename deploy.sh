#!/bin/bash
# ==============================================================================
# linux-hardening-setup: deploy.sh
# Purpose: Remote orchestrator for provisioning servers from an operator workstation.
# ==============================================================================
set -Eeuo pipefail

DEPLOY_ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source foundational modules
# shellcheck source=lib/constants.sh
source "${DEPLOY_ROOT_DIR}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${DEPLOY_ROOT_DIR}/lib/common.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${DEPLOY_ROOT_DIR}/lib/deploy_ssh.sh"
# shellcheck source=lib/deploy_profile.sh
source "${DEPLOY_ROOT_DIR}/lib/deploy_profile.sh"

CONFIG_FILE="${DEPLOY_ROOT_DIR}/config/server.conf"
DRY_RUN=false
RUN_VERIFY_ONLY=false
IS_LOCAL_MODE=false
RESET_HOST_KEYS=false
TARGET_PHASE=""
ROLLBACK_DIR=""
ASKPASS_SCRIPT=""
LOCAL_BUNDLE_DIR=""
BUNDLE_TAR=""
CM_SOCK="/tmp/deploy-cm-$$"
CONNECT_PORT=""
CONNECT_USER=""
IS_REPEAT_RUN=false
REPEAT_DETECTION_REASON=""
RESOLVED_KEY_FILE=""

cleanup() {
    if [[ -n "${LOCAL_BUNDLE_DIR:-}" && -d "${LOCAL_BUNDLE_DIR}" ]]; then
        rm -rf "${LOCAL_BUNDLE_DIR}"
    fi
    if [[ -n "${BUNDLE_TAR:-}" && -f "${BUNDLE_TAR}" ]]; then
        rm -f "${BUNDLE_TAR}"
    fi
    if [[ -n "${ASKPASS_SCRIPT:-}" && -f "${ASKPASS_SCRIPT}" ]]; then
        rm -f "${ASKPASS_SCRIPT}"
    fi
    if [[ -n "${CM_SOCK:-}" && -S "${CM_SOCK}" ]]; then
        ssh -O exit -o "ControlPath=${CM_SOCK}" "${CONNECT_USER:-${INITIAL_USER:-unknown}}@${SERVER_IP:-unknown}" 2> /dev/null || true
        rm -f "${CM_SOCK}" 2> /dev/null || true
    fi
}
trap cleanup EXIT INT TERM

print_usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Provisioning and hardening orchestrator for linux-hardening-setup.

Options:
  --config <path>       Path to server configuration file (default: config/server.conf)
  --local               Execute hardening suite directly on the local machine (bypasses SSH)
  --dry-run             Validate configuration and prerequisites without changing server
  --phase <1-6>         Execute only the specified phase (1 to 6)
  --verify              Run post-hardening compliance verification test suite
  --rollback <dir>      Restore system configuration from a backup directory
  --reset-host-keys     Remove stale known_hosts entries for target host before connecting
  -h, --help            Show this help message and exit

Examples:
  ./deploy.sh --config config/server.conf
  ./deploy.sh --local --config config/server.conf
  ./deploy.sh --dry-run
  ./deploy.sh --verify
  ./deploy.sh --phase 1
  ./deploy.sh --rollback /var/backups/hardening-20261120-120000.123
EOF
}

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --config)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --config requires a valid file path argument."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                CONFIG_FILE="$2"
                shift 2
                ;;
            --local)
                IS_LOCAL_MODE=true
                shift
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --verify)
                RUN_VERIFY_ONLY=true
                shift
                ;;
            --phase)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --phase requires a phase number (1-6)."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                if [[ ! "$2" =~ ^[1-6]$ ]]; then
                    log_error "Invalid phase '$2'. Phase must be an integer between 1 and 6."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                TARGET_PHASE="$2"
                shift 2
                ;;
            --rollback)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                    log_error "Option --rollback requires a backup directory argument."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                if ! validate_rollback_dir_path "$2"; then
                    log_error "Invalid --rollback path '$2'. Must be an absolute path without '..' traversal or shell metacharacters."
                    print_usage
                    exit "${EXIT_ERR_ARGS}"
                fi
                ROLLBACK_DIR="$2"
                shift 2
                ;;
            --reset-host-keys)
                RESET_HOST_KEYS=true
                shift
                ;;
            -h | --help)
                print_usage
                exit "${EXIT_SUCCESS}"
                ;;
            *)
                log_error "Unknown option: $1"
                print_usage
                exit "${EXIT_ERR_ARGS}"
                ;;
        esac
    done

    # Validate mutually exclusive action flags
    local action_count=0
    [[ -n "${TARGET_PHASE}" ]] && action_count=$((action_count + 1))
    [[ "${RUN_VERIFY_ONLY}" == "true" ]] && action_count=$((action_count + 1))
    [[ -n "${ROLLBACK_DIR}" ]] && action_count=$((action_count + 1))
    if ((action_count > 1)); then
        log_error "Options --phase, --verify, and --rollback are mutually exclusive."
        print_usage
        exit "${EXIT_ERR_ARGS}"
    fi
}

validate_prerequisites() {
    log_info "Validating local workstation prerequisites..."
    if ! command -v ssh &> /dev/null; then
        log_fatal "OpenSSH client ('ssh') is not installed locally."
    fi
    if ! command -v scp &> /dev/null; then
        log_fatal "OpenSSH copy tool ('scp') is not installed locally."
    fi
    if ! command -v tar &> /dev/null; then
        log_fatal "Tar archiving utility ('tar') is not installed locally."
    fi
    log_success "Local prerequisites verified."
}

ensure_remote_prerequisites() {
    log_info "Checking remote prerequisites on ${SERVER_IP}..."
    if ! run_remote_ssh "command -v tar >/dev/null 2>&1"; then
        log_warn "Remote host is missing 'tar'. Attempting automated installation..."
        local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
        local tar_ok=false
        if [[ "${active_user}" != "root" ]]; then
            if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
                run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "sudo -S -p '' sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
            else
                run_remote_ssh "sudo sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
            fi
        else
            run_remote_ssh "sh -c 'apt-get update && apt-get install -y tar'" "${REMOTE_PREREQ_TIMEOUT_SEC}" && tar_ok=true
        fi

        if [[ "${tar_ok}" != "true" ]]; then
            log_fatal "Remote host is missing 'tar' and automated installation failed."
        fi
        log_success "Remote 'tar' utility installed successfully."
    fi
}

execute_local_mode() {
    log_info "Execution mode: LOCAL (executing setup.sh directly on this machine)..."
    local local_args=()
    if [[ -n "${CONFIG_FILE:-}" ]]; then
        local_args+=(--config "${CONFIG_FILE}")
    fi
    if [[ "${DRY_RUN}" == "true" ]]; then
        local_args+=(--dry-run)
    fi
    if [[ "${RUN_VERIFY_ONLY}" == "true" ]]; then
        local_args+=(--verify)
    fi
    if [[ -n "${TARGET_PHASE}" ]]; then
        local_args+=(--phase "${TARGET_PHASE}")
    fi
    if [[ -n "${ROLLBACK_DIR}" ]]; then
        local_args+=(--rollback "${ROLLBACK_DIR}")
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
        exit $?
    fi

    if [[ "$(id -u)" -ne 0 ]]; then
        if ! command -v sudo &> /dev/null; then
            log_fatal "Local execution requires root privileges or 'sudo' utility."
        fi
        log_info "Elevating privileges using sudo for local execution..."
        exec sudo "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
    else
        exec "${DEPLOY_ROOT_DIR}/setup.sh" "${local_args[@]}"
    fi
}

verify_bundle_tarball() {
    local tarball="$1"
    if [[ ! -f "${tarball}" ]]; then
        log_fatal "Bundle archive not found for verification: ${tarball}"
    fi
    if ! command -v python3 > /dev/null 2>&1; then
        log_fatal "python3 is required to verify deployment bundle contents."
    fi

    local verify_rc=0
    python3 - "${tarball}" << 'PYEOF' || verify_rc=$?
import os
import posixpath
import sys
import tarfile

tar_path = sys.argv[1]
forbidden_dirs = {".git", ".agents", ".github", "tests", "coverage"}
allowed_confs = {"config/server.conf", "config/server.conf.example"}
forbidden_exts = (".key", ".pem", ".log", ".swp")

violations = []
with tarfile.open(tar_path, "r:gz") as tf:
    for member in tf.getmembers():
        raw_name = member.name
        norm = posixpath.normpath(raw_name.lstrip("./"))
        if raw_name.startswith("/") or ".." in raw_name.split("/"):
            violations.append(f"unsafe path: {raw_name}")
            continue
        if member.issym() or member.islnk():
            link_target = member.linkname
            if link_target.startswith("/") or ".." in link_target.split("/"):
                violations.append(f"unsafe link target: {norm} -> {link_target}")
                continue
        parts = [p for p in norm.split("/") if p]
        if any(p in forbidden_dirs for p in parts):
            violations.append(f"forbidden directory entry: {norm}")
            continue
        base = os.path.basename(norm)
        if base == ".env" or base.startswith(".env."):
            violations.append(f"forbidden env file: {norm}")
        elif base.startswith("id_"):
            violations.append(f"forbidden SSH key file: {norm}")
        elif base == "known_hosts":
            violations.append(f"forbidden known_hosts file: {norm}")
        elif base.endswith(forbidden_exts):
            violations.append(f"forbidden extension: {norm}")
        elif base.endswith(".conf") and norm not in allowed_confs:
            violations.append(f"unexpected .conf file: {norm}")

if violations:
    for v in violations:
        sys.stderr.write(f"ERROR: Bundle security verification failed: {v}\n")
    sys.exit(1)
PYEOF
    if [[ "${verify_rc}" -ne 0 ]]; then
        log_fatal "Deployment bundle failed defense-in-depth verification; refusing to upload."
    fi
}

build_deploy_bundle() {
    local repo_dir="$1"
    local active_conf="$2"
    local output_tar="$3"
    local embed_pubkey="${4:-}"
    local embed_admin_user="${5:-}"

    local stage_dir=""
    local seed_tar=""
    stage_dir="$(mktemp -d /tmp/hardening-build.XXXXXX)"
    seed_tar="$(mktemp /tmp/hardening-seed.XXXXXX.tar.gz)"
    chmod "${PERM_BACKUP_DIR}" "${stage_dir}"
    chmod "${PERM_SECURE_CONFIG}" "${seed_tar}"

    local bundle_builder="${repo_dir}/.agents/scripts/build-release-bundle.sh"
    if [[ -x "${bundle_builder}" ]]; then
        if ! "${bundle_builder}" --repo-root "${repo_dir}" --output "${seed_tar}" --stage-dir "${stage_dir}"; then
            rm -rf "${stage_dir}" "${seed_tar}"
            log_fatal "Allowlisted bundle builder failed."
        fi
    else
        # Fallback for extracted release archives where .agents/ is intentionally absent
        local runtime_allowlist=(
            deploy.sh
            setup.sh
            VERSION
            LICENSE
            README.md
            README_RU.md
            config/server.conf.example
            lib
            templates
        )
        local entry
        for entry in "${runtime_allowlist[@]}"; do
            if [[ ! -e "${repo_dir}/${entry}" ]]; then
                rm -rf "${stage_dir}" "${seed_tar}"
                log_fatal "Required runtime bundle entry missing: ${repo_dir}/${entry}"
            fi
        done
        tar -C "${repo_dir}" \
            --sort=name \
            --mtime='UTC 1970-01-01' \
            --owner=0 \
            --group=0 \
            --numeric-owner \
            --exclude='*.conf' \
            --exclude='.env' \
            --exclude='.env.*' \
            --exclude='id_*' \
            --exclude='*.pem' \
            --exclude='*.key' \
            --exclude='known_hosts' \
            --exclude='*.log' \
            --exclude='*.swp' \
            -cf - \
            "${runtime_allowlist[@]}" \
            | gzip -n > "${seed_tar}"
        tar -xzf "${seed_tar}" -C "${stage_dir}"
    fi
    rm -f "${seed_tar}"

    mkdir -p "${stage_dir}/config"
    cp -a "${active_conf}" "${stage_dir}/config/server.conf"
    chmod "${PERM_SECURE_CONFIG}" "${stage_dir}/config/server.conf"

    sanitize_bundle_config "${stage_dir}/config/server.conf" "${embed_pubkey}" "${embed_admin_user}"

    tar -C "${stage_dir}" \
        --sort=name \
        --owner=0 \
        --group=0 \
        --numeric-owner \
        -cf - . \
        | gzip -n > "${output_tar}"
    chmod "${PERM_SECURE_CONFIG}" "${output_tar}"
    rm -rf "${stage_dir}"

    verify_bundle_tarball "${output_tar}"
}

attempt_remote_rollback() {
    local remote_backup_dir="${1:-}"
    local remote_temp_dir="${2:-}"
    local use_sudo_stdin="${3:-false}"
    if [[ -z "${remote_backup_dir}" ]] || ! validate_rollback_dir_path "${remote_backup_dir}"; then
        log_warn "No valid remote backup directory available for automated post-hardening rollback."
        return 1
    fi
    if [[ -z "${remote_temp_dir}" || ! "${remote_temp_dir}" =~ ^/tmp/hardening\.[A-Za-z0-9]{6,}$ ]]; then
        log_warn "No valid remote staging directory available for automated post-hardening rollback."
        return 1
    fi
    local q_dir="" q_remote_dir=""
    printf -v q_dir '%q' "${remote_backup_dir}"
    printf -v q_remote_dir '%q' "${remote_temp_dir}"
    log_warn "Attempting bounded remote rollback from ${remote_backup_dir}..."
    local rb_cmd="cd ${q_remote_dir} && ./setup.sh --rollback ${q_dir}"
    if [[ "${CONNECT_USER:-}" != "root" || "${INITIAL_PRIVILEGE_ESCALATION:-}" == "sudo_password" || "${INITIAL_PRIVILEGE_ESCALATION:-}" == "sudo_nopasswd" ]]; then
        if [[ "${use_sudo_stdin}" == "true" ]]; then
            rb_cmd="cd ${q_remote_dir} && sudo -S -p '' ./setup.sh --rollback ${q_dir}"
        else
            rb_cmd="cd ${q_remote_dir} && sudo ./setup.sh --rollback ${q_dir}"
        fi
    fi
    if [[ "${use_sudo_stdin}" == "true" ]]; then
        if run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "${rb_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}"; then
            log_warn "Remote rollback completed from ${remote_backup_dir}."
            return 0
        fi
    elif run_remote_ssh "${rb_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}"; then
        log_warn "Remote rollback completed from ${remote_backup_dir}."
        return 0
    fi
    log_error "Automated remote rollback failed for ${remote_backup_dir}."
    return 1
}

verify_post_hardening_ssh() {
    if [[ "${RUN_VERIFY_ONLY}" == "true" || -n "${ROLLBACK_DIR}" || (-n "${TARGET_PHASE}" && "${TARGET_PHASE}" != "2") ]]; then
        return 0
    fi

    log_info "Verifying post-hardening SSH access on port ${TARGET_SSH_PORT} as ${TARGET_ADMIN_USER}..."
    local privkey_file=""
    privkey_file="$(resolve_ssh_key_file)"
    local failures=0

    # Check 1: Key Availability
    if [[ -z "${privkey_file}" || ! -f "${privkey_file}" || ! -r "${privkey_file}" ]]; then
        log_error "[FAIL] SSH Key Availability: private key missing or unreadable ('${privkey_file:-unset}'). Manual check: ssh -p ${TARGET_SSH_PORT} ${TARGET_ADMIN_USER}@${SERVER_IP}"
        return "${EXIT_ERR_SECURITY}"
    fi
    log_success "[PASS] SSH Key Availability: readable key found at ${privkey_file}."

    local test_ssh_opts=(
        -p "${TARGET_SSH_PORT}"
        -i "${privkey_file}"
        -o "BatchMode=yes"
        -o "ControlMaster=no"
        -o "ControlPath=none"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
    )
    append_ssh_extra_opts test_ssh_opts "${SSH_EXTRA_OPTS:-}"

    # Check 2: Independent Auth (never reuses multiplexed ControlMaster socket)
    local auth_out=""
    if auth_out="$(timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
        "${TARGET_ADMIN_USER}@${SERVER_IP}" "whoami; hostname" 2> /dev/null)"; then
        local remote_whoami=""
        remote_whoami="$(printf '%s\n' "${auth_out}" | head -n1 | tr -d '[:space:]')"
        if [[ "${remote_whoami}" == "${TARGET_ADMIN_USER}" ]]; then
            log_success "[PASS] Independent SSH Auth: authenticated as '${remote_whoami}' on port ${TARGET_SSH_PORT}."
        else
            log_error "[FAIL] Independent SSH Auth: expected user '${TARGET_ADMIN_USER}', got '${remote_whoami}'."
            failures=$((failures + 1))
        fi
    else
        log_error "[FAIL] Independent SSH Auth: could not connect to ${TARGET_ADMIN_USER}@${SERVER_IP}:${TARGET_SSH_PORT}. Manual test: ssh -p ${TARGET_SSH_PORT} -i '${privkey_file}' ${TARGET_ADMIN_USER}@${SERVER_IP}"
        failures=$((failures + 1))
    fi

    # Check 3: Privilege Elevation Check
    if ((failures == 0)); then
        if [[ "${ALLOW_PASSWORDLESS_SUDO:-false}" == "true" ]]; then
            if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
                "${TARGET_ADMIN_USER}@${SERVER_IP}" "sudo -n true" 2> /dev/null; then
                log_success "[PASS] Privilege Elevation: passwordless sudo verified for '${TARGET_ADMIN_USER}'."
            else
                log_error "[FAIL] Privilege Elevation: 'sudo -n true' failed for '${TARGET_ADMIN_USER}'."
                failures=$((failures + 1))
            fi
        else
            if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
                "${TARGET_ADMIN_USER}@${SERVER_IP}" "id -nG | grep -qw sudo || id -nG | grep -qw wheel" 2> /dev/null; then
                log_success "[PASS] Privilege Elevation: '${TARGET_ADMIN_USER}' holds admin group membership."
            else
                log_error "[FAIL] Privilege Elevation: '${TARGET_ADMIN_USER}' lacks admin group (sudo/wheel) membership."
                failures=$((failures + 1))
            fi
        fi
    fi

    # Check 4: Negative Checks (port 22 closed + root rejected on TARGET_SSH_PORT)
    local legacy_opts=(
        -p "${PORT_SSH_DEFAULT}"
        -i "${privkey_file}"
        -o "BatchMode=yes"
        -o "ControlMaster=no"
        -o "ControlPath=none"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
    )
    append_ssh_extra_opts legacy_opts "${SSH_EXTRA_OPTS:-}"
    if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${legacy_opts[@]}" \
        "${TARGET_ADMIN_USER}@${SERVER_IP}" "true" 2> /dev/null; then
        log_error "[FAIL] Legacy Port ${PORT_SSH_DEFAULT} Check: SSH still accepted login on port ${PORT_SSH_DEFAULT}!"
        failures=$((failures + 1))
    else
        log_success "[PASS] Legacy Port ${PORT_SSH_DEFAULT} Check: port ${PORT_SSH_DEFAULT} rejected/closed."
    fi

    if timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${test_ssh_opts[@]}" \
        "root@${SERVER_IP}" "true" 2> /dev/null; then
        log_error "[FAIL] Root Login Check: root login was unexpectedly accepted on port ${TARGET_SSH_PORT}!"
        failures=$((failures + 1))
    else
        log_success "[PASS] Root Login Check: root login rejected on port ${TARGET_SSH_PORT}."
    fi

    if ((failures > 0)); then
        log_error "Post-hardening SSH verification FAILED (${failures} check(s))."
        return "${EXIT_ERR_SECURITY}"
    fi
    return 0
}

sanitize_bundle_config() {
    local conf_path="$1"
    local embed_pubkey="${2:-}"
    local embed_admin_user="${3:-}"

    if ! command -v python3 > /dev/null 2>&1; then
        log_fatal "python3 is required to sanitize deployment bundle config safely."
    fi

    EMBED_PUBKEY="${embed_pubkey}" \
        EMBED_ADMIN_USER="${embed_admin_user}" \
        python3 - "${conf_path}" << 'PYEOF'
import os
import re
import sys

conf_path = sys.argv[1]
embed_pubkey = os.environ.get("EMBED_PUBKEY", "")
embed_admin_user = os.environ.get("EMBED_ADMIN_USER", "")

def dq_escape(val):
    for ch in ("\n", "\r", "\0"):
        if ch in val:
            raise SystemExit("ERROR: Control character forbidden in embedded configuration value.")
    return val.replace("\\", "\\\\").replace('"', '\\"')

strip_keys = {"INITIAL_PASSWORD", "SUDO_PASSWORD"}
key_re = re.compile(r"^(\s*)(export\s+)?([A-Z_][A-Z0-9_]*)\s*=.*$")

with open(conf_path, "r", encoding="utf-8") as f:
    lines = f.readlines()

out_lines = []
for raw in lines:
    m = key_re.match(raw)
    if m and m.group(3) in strip_keys:
        prefix = m.group(1) + (m.group(2) or "")
        out_lines.append(f'{prefix}{m.group(3)}=""\n')
    else:
        out_lines.append(raw)

if embed_pubkey:
    out_lines.append("\n# Auto-embedded by deploy.sh from local operator workstation\n")
    out_lines.append(f'TARGET_ADMIN_SSH_PUBKEY="{dq_escape(embed_pubkey)}"\n')
    out_lines.append('TARGET_ADMIN_SSH_PUBKEY_FILE=""\n')

if embed_admin_user:
    out_lines.append("\n# Auto-embedded by deploy.sh from remote user resolution\n")
    out_lines.append(f'TARGET_ADMIN_USER="{dq_escape(embed_admin_user)}"\n')

tmp_out = f"{conf_path}.tmp"
with open(tmp_out, "w", encoding="utf-8") as f:
    f.writelines(out_lines)
os.chmod(tmp_out, 0o600)
os.replace(tmp_out, conf_path)

# Fail-closed verification that stripped keys are strictly empty
with open(conf_path, "r", encoding="utf-8") as f:
    for raw in f:
        m = key_re.match(raw)
        if m and m.group(3) in strip_keys:
            val_part = raw.split("=", 1)[1].strip()
            if val_part not in ('""', "''", ""):
                raise SystemExit(f"ERROR: Secret key '{m.group(3)}' was not stripped from bundle config.")
PYEOF
}

main() {
    parse_arguments "$@"

    load_config "${CONFIG_FILE}"
    validate_config

    # Support local execution mode (bypasses SSH)
    if [[ "${IS_LOCAL_MODE}" == "true" || "${EXECUTION_MODE:-}" == "local" ]]; then
        execute_local_mode
    fi

    if [[ "${RESET_HOST_KEYS}" == "true" || "${RESET_KNOWN_HOSTS:-false}" == "true" ]]; then
        cleanup_stale_hostkeys
    fi
    validate_prerequisites
    detect_connection_profile
    setup_auth_wrapper
    verify_remote_connectivity
    resolve_remote_admin_account
    resolve_remote_privilege_escalation
    log_connection_profile_summary

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_success "Remote dry run validation completed successfully."
        exit "${EXIT_SUCCESS}"
    fi

    # Ensure remote host has basic tools before bundle transfer
    ensure_remote_prerequisites

    # Create temporary allowlisted bundle tarball on local machine (registered in EXIT trap)
    log_info "Creating allowlisted deployment bundle..."
    local embed_pubkey=""
    if [[ -z "${TARGET_ADMIN_SSH_PUBKEY:-}" && -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE}" ]]; then
        embed_pubkey="$(cat "${TARGET_ADMIN_SSH_PUBKEY_FILE}")"
    fi

    BUNDLE_TAR="$(mktemp /tmp/hardening-bundle.XXXXXX.tar.gz)"
    chmod "${PERM_SECURE_CONFIG}" "${BUNDLE_TAR}"
    local bundle_tar="${BUNDLE_TAR}"
    build_deploy_bundle "${DEPLOY_ROOT_DIR}" "${CONFIG_FILE}" "${bundle_tar}" "${embed_pubkey}" "${TARGET_ADMIN_USER:-}"

    # Prepare restricted remote directory atomically via mktemp -d (zero predictable /tmp paths)
    local remote_temp_dir
    remote_temp_dir="$(run_remote_ssh "d=\$(mktemp -d /tmp/hardening.XXXXXX) && chmod ${PERM_OWNER_EXEC} \"\${d}\" && printf '%s\n' \"\${d}\"")"
    if [[ ! "${remote_temp_dir}" =~ ^/tmp/hardening\.[A-Za-z0-9]{6,}$ ]]; then
        log_fatal "Unexpected remote staging directory returned by mktemp: '${remote_temp_dir}'"
    fi
    log_info "Created remote staging directory: ${remote_temp_dir}..."

    # Upload bundle
    log_info "Uploading deployment bundle to ${SERVER_IP}..."
    run_remote_scp "${bundle_tar}" "${remote_temp_dir}/bundle.tar.gz"
    rm -f "${bundle_tar}"
    BUNDLE_TAR=""

    # Extract and execute setup.sh on remote server with strict printf '%q' escaping
    log_info "Extracting bundle and executing setup.sh remotely..."
    local setup_args_arr=(--config "config/server.conf")
    if [[ "${RUN_VERIFY_ONLY}" == "true" ]]; then
        setup_args_arr=(--config "config/server.conf" --verify)
    elif [[ -n "${TARGET_PHASE}" ]]; then
        setup_args_arr=(--config "config/server.conf" --phase "${TARGET_PHASE}")
    elif [[ -n "${ROLLBACK_DIR}" ]]; then
        setup_args_arr=(--rollback "${ROLLBACK_DIR}")
    fi

    local setup_args=""
    local arg q_arg
    for arg in "${setup_args_arr[@]}"; do
        printf -v q_arg '%q' "${arg}"
        setup_args+="${setup_args:+ }${q_arg}"
    done

    local q_remote_dir=""
    printf -v q_remote_dir '%q' "${remote_temp_dir}"
    # Keep remote_temp_dir until post-hardening verification & optional rollback finish
    local exec_cmd="cd ${q_remote_dir} && tar -xzf bundle.tar.gz && chmod +x setup.sh"
    local use_sudo_stdin=false

    if [[ "${CONNECT_USER}" != "root" || "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" || "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_nopasswd" ]]; then
        if [[ "${INITIAL_PRIVILEGE_ESCALATION}" == "sudo_password" ]]; then
            exec_cmd="${exec_cmd} && sudo -S -p '' ./setup.sh ${setup_args}"
            use_sudo_stdin=true
        else
            exec_cmd="${exec_cmd} && sudo ./setup.sh ${setup_args}"
        fi
    else
        exec_cmd="${exec_cmd} && ./setup.sh ${setup_args}"
    fi

    local remote_exec_rc=0
    if [[ "${use_sudo_stdin}" == "true" ]]; then
        run_remote_ssh_with_stdin "${SUDO_PASSWORD}" "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" || remote_exec_rc=$?
    else
        run_remote_ssh "${exec_cmd}" "${DEPLOY_EXECUTION_TIMEOUT_SEC}" || remote_exec_rc=$?
    fi
    if [[ "${remote_exec_rc}" -ne 0 ]]; then
        run_remote_ssh "rm -rf ${q_remote_dir}" "${CONNECT_TIMEOUT_SEC}" > /dev/null 2>&1 || true
        log_fatal "Remote setup execution failed on ${SERVER_IP} (remote_exit=${remote_exec_rc})."
    fi

    log_success "Remote setup execution finished."
    if ! verify_post_hardening_ssh; then
        log_error "Aborting deployment: post-hardening SSH verification failed!"
        local backup_base="${BACKUP_BASE_DIR:-${DEFAULT_BACKUP_BASE_DIR}}"
        local q_backup_base=""
        printf -v q_backup_base '%q' "${backup_base}"
        local latest_backup=""
        latest_backup="$(run_remote_ssh "find ${q_backup_base} -maxdepth 1 -type d -name 'hardening-*' 2>/dev/null | sort -V | tail -n1" 2> /dev/null || true)"
        if [[ -n "${latest_backup}" ]]; then
            attempt_remote_rollback "${latest_backup}" "${remote_temp_dir}" "${use_sudo_stdin}" || true
        fi
        run_remote_ssh "rm -rf ${q_remote_dir}" "${CONNECT_TIMEOUT_SEC}" > /dev/null 2>&1 || true
        exit "${EXIT_ERR_SECURITY}"
    fi
    run_remote_ssh "rm -rf ${q_remote_dir}" "${CONNECT_TIMEOUT_SEC}" > /dev/null 2>&1 || true
    log_success "Remote deployment and server hardening completed successfully!"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
