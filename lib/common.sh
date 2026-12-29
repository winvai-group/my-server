#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/common.sh
# Purpose: Shared logging, atomic backups, rollback, and configuration validation.
# ==============================================================================

# Include guard
if [[ -n "${_LINUX_HARDENING_COMMON_LOADED:-}" ]]; then
    # shellcheck disable=SC2317
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_COMMON_LOADED=1

# Ensure constants are loaded
if [[ -z "${PORT_HTTP:-}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    # shellcheck source=lib/constants.sh
    source "${SCRIPT_DIR}/constants.sh"
fi

# Global state variables
BACKUP_RUN_DIR=""
LOG_FILE="${DEFAULT_LOG_FILE}"

# Color codes for terminal output
readonly COLOR_RESET="\033[0m"
readonly COLOR_RED="\033[1;31m"
readonly COLOR_GREEN="\033[1;32m"
readonly COLOR_YELLOW="\033[1;33m"
readonly COLOR_CYAN="\033[1;36m"

# ------------------------------------------------------------------------------
# Logging Helpers
# ------------------------------------------------------------------------------
#######################################
# Formats and emits a log message with level, color, and timestamp.
# Globals:
#   COLOR_RESET (read)
#   LOG_FILE (read)
# Arguments:
#   Log level string (e.g. INFO, WARN, ERROR, SUCCESS, FATAL)
#   ANSI color code string
#   Message text string(s)
# Outputs:
#   Colorized output to stdout, raw text appended to LOG_FILE if accessible
#######################################
log_message() {
    local level="$1"
    local color="$2"
    shift 2
    local message="$*"
    local timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"

    # Print to console with color
    echo -e "${color}[${timestamp}] [${level}]${COLOR_RESET} ${message}"

    # Append to log file if directory exists and is writable
    local log_dir
    log_dir="$(dirname "${LOG_FILE}")"
    if [[ -d "${log_dir}" && -w "${log_dir}" ]]; then
        echo "[${timestamp}] [${level}] ${message}" >> "${LOG_FILE}" 2> /dev/null || true
    fi
}

log_info() { log_message "INFO" "${COLOR_CYAN}" "$@"; }
log_warn() { log_message "WARN" "${COLOR_YELLOW}" "$@"; }
log_error() { log_message "ERROR" "${COLOR_RED}" "$@"; }
log_success() { log_message "SUCCESS" "${COLOR_GREEN}" "$@"; }

#######################################
# Emits a fatal error message and terminates script execution.
# Globals:
#   COLOR_RED (read)
#   EXIT_ERR_EXEC (read)
# Arguments:
#   Fatal error message string(s)
# Outputs:
#   Error message to stdout/stderr and log file
# Returns:
#   Exits immediately with EXIT_ERR_EXEC
#######################################
log_fatal() {
    log_message "FATAL" "${COLOR_RED}" "$@"
    exit "${EXIT_ERR_EXEC}"
}

# ------------------------------------------------------------------------------
# User Environment Helpers
# ------------------------------------------------------------------------------
#######################################
# Resolves the absolute home directory for a system user without eval.
# Globals:
#   None
# Arguments:
#   Username (string)
# Outputs:
#   User home directory path to stdout
# Returns:
#   0 if resolved, 1 if user not found or error
#######################################
get_user_home() {
    local target_user="$1"
    local resolved_home=""

    if command -v getent &> /dev/null; then
        resolved_home="$(getent passwd "${target_user}" 2> /dev/null | cut -d: -f6)"
    fi

    if [[ -z "${resolved_home}" && -f "/etc/passwd" ]]; then
        resolved_home="$(awk -v u="${target_user}" -F: '$1 == u { print $6 }' /etc/passwd)"
    fi

    if [[ -z "${resolved_home}" ]]; then
        return 1
    fi

    echo "${resolved_home}"
    return 0
}

#######################################
# Safely appends a line to a file, inserting a leading newline if the existing
# non-empty file does not end with a newline character.
# Arguments:
#   Target file path
#   Line content string to append
# Returns:
#   0 on success
#######################################
append_line_safely() {
    local target_file="$1"
    local line="$2"
    local target_dir
    target_dir="$(dirname "${target_file}")"

    if [[ ! -d "${target_dir}" ]]; then
        mkdir -p "${target_dir}"
    fi
    if [[ ! -f "${target_file}" ]]; then
        touch "${target_file}"
    fi

    if [[ -s "${target_file}" ]]; then
        local trailing_nl_count
        trailing_nl_count="$(tail -c 1 "${target_file}" | wc -l | tr -d '[:space:]')"
        if [[ "${trailing_nl_count}" == "0" ]]; then
            printf '\n' >> "${target_file}"
        fi
    fi

    printf '%s\n' "${line}" >> "${target_file}"
}

#######################################
# Detects whether the current process is running inside a container (Docker/LXC).
# Globals:
#   None
# Arguments:
#   None
# Returns:
#   0 if running inside a container, 1 on a real host/VM
#######################################
is_container_env() {
    if [[ -f /.dockerenv || -f /run/.containerenv ]]; then
        return 0
    fi
    if command -v systemd-detect-virt &> /dev/null; then
        if systemd-detect-virt --container --quiet 2> /dev/null; then
            return 0
        fi
    fi
    if [[ -r /proc/1/cgroup ]] && grep -qE '(docker|lxc|kubepods|containerd)' /proc/1/cgroup 2> /dev/null; then
        return 0
    fi
    return 1
}

# ------------------------------------------------------------------------------
# Backup Subsystem
# ------------------------------------------------------------------------------
#######################################
# Initializes the atomic backup directory with 3-digit millisecond precision.
# Globals:
#   BACKUP_RUN_DIR (read, modified)
#   BACKUP_BASE_DIR (read optional)
#   DEFAULT_BACKUP_BASE_DIR (read)
#   PERM_BACKUP_DIR (read)
#   PERM_SECURE_CONFIG (read)
# Arguments:
#   None
# Outputs:
#   Status message to log
#######################################
init_backup_directory() {
    if [[ -z "${BACKUP_RUN_DIR}" ]]; then
        local base_dir="${BACKUP_BASE_DIR:-${DEFAULT_BACKUP_BASE_DIR}}"
        local timestamp
        timestamp="$(date '+%Y%m%d-%H%M%S.%3N')"
        BACKUP_RUN_DIR="${base_dir}/hardening-${timestamp}"
        mkdir -p "${BACKUP_RUN_DIR}"
        chmod "${PERM_BACKUP_DIR}" "${BACKUP_RUN_DIR}"
        touch "${BACKUP_RUN_DIR}/manifest.log"
        chmod "${PERM_SECURE_CONFIG}" "${BACKUP_RUN_DIR}/manifest.log"
        log_info "Initialized atomic backup run directory: ${BACKUP_RUN_DIR}"
    fi
}

#######################################
# Takes an atomic snapshot of a system configuration file before modification.
# Preserves directory hierarchy, file permissions, ownership, and SHA-256 hash.
# Globals:
#   BACKUP_RUN_DIR (read)
# Arguments:
#   Target absolute file path to backup
# Outputs:
#   Log message and manifest.log entry with millisecond precision
# Returns:
#   0 on success or if target does not exist
#######################################
backup_config_file() {
    local target_file="$1"

    init_backup_directory

    if [[ ! -e "${target_file}" && ! -L "${target_file}" ]]; then
        if ! awk -F'|' -v t="${target_file}" '$5 == t { found = 1 } END { exit !found }' "${BACKUP_RUN_DIR}/manifest.log"; then
            local new_ts
            new_ts="$(date '+%Y-%m-%d %H:%M:%S.%3N')"
            echo "${new_ts}|NEW|000|root:root|${target_file}" \
                >> "${BACKUP_RUN_DIR}/manifest.log"
            log_info "Recorded newly created target path for rollback cleanup: ${target_file}"
        fi
        return 0
    fi

    # Preserve the initial pre-run snapshot if this path was already backed up
    # during the same run (also prevents cp failing on dangling relative symlinks
    # such as /etc/resolv.conf replaced with bootstrap resolvers before Phase 5).
    local backup_dest="${BACKUP_RUN_DIR}${target_file}"
    if [[ -e "${backup_dest}" || -L "${backup_dest}" ]]; then
        log_info "Backup already recorded at ${backup_dest}; preserving initial snapshot."
        return 0
    fi

    local file_hash file_perm file_owner timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S.%3N')"
    file_hash="$(sha256sum "${target_file}" | awk '{print $1}')"
    file_perm="$(stat -c '%a' "${target_file}")"
    file_owner="$(stat -c '%U:%G' "${target_file}")"

    # Copy preserving full path hierarchy and metadata
    local backup_target_dir
    backup_target_dir="${BACKUP_RUN_DIR}$(dirname "${target_file}")"
    mkdir -p "${backup_target_dir}"
    cp -a "${target_file}" "${backup_dest}"

    # Append to manifest log
    echo "${timestamp}|${file_hash}|${file_perm}|${file_owner}|${target_file}" \
        >> "${BACKUP_RUN_DIR}/manifest.log"

    log_info "Backed up: ${target_file} -> ${BACKUP_RUN_DIR}${target_file}"
}

_unit_exists() {
    local unit="$1"
    systemctl list-unit-files "${unit}" --no-legend 2> /dev/null | grep -q "^${unit}"
}

#######################################
# Restores files from an atomic backup snapshot in reverse order (LIFO).
# Verifies SHA-256 digests before overwriting, removes files marked NEW, and
# reloads/restarts only subsystems whose configuration paths were modified.
# Globals:
#   None
# Arguments:
#   Path to the backup directory snapshot containing manifest.log
# Outputs:
#   Rollback restoration logs
#######################################
restore_backup() {
    local backup_dir="$1"
    local manifest="${backup_dir}/manifest.log"

    if [[ ! -d "${backup_dir}" || ! -f "${manifest}" ]]; then
        log_fatal "Invalid backup directory or missing manifest.log at ${backup_dir}"
    fi

    log_warn "Starting rollback from backup snapshot: ${backup_dir}"

    local restore_errors=0
    local touch_ssh=false
    local touch_nginx=false
    local touch_ufw=false
    local touch_sysctl=false
    local touch_fail2ban=false
    local touch_audit=false
    local touch_journald=false
    local touch_dnscrypt=false
    local touch_resolved=false
    local touch_nm=false
    local touch_restic=false
    local removed_restic_timer=false
    local touch_apport=false

    local _ts orig_hash orig_perm orig_owner orig_file
    while IFS='|' read -r _ts orig_hash orig_perm orig_owner orig_file; do
        [[ -z "${orig_file}" ]] && continue
        # Validate absolute target path with no traversal segments
        if [[ "${orig_file}" != /* || "${orig_file}" =~ (^|/)\.\.(/|$) ]]; then
            log_error "Refusing unsafe rollback target path: '${orig_file}'"
            restore_errors=$((restore_errors + 1))
            continue
        fi

        local modified_ok=false
        if [[ "${orig_hash}" == "NEW" ]]; then
            if [[ -d "${orig_file}" && ! -L "${orig_file}" ]]; then
                log_error "Refusing to remove directory marked NEW during rollback: '${orig_file}'"
                restore_errors=$((restore_errors + 1))
                continue
            fi
            if [[ -e "${orig_file}" || -L "${orig_file}" ]]; then
                log_info "Removing file created during hardening run: ${orig_file}"
                if rm -f -- "${orig_file}"; then
                    modified_ok=true
                    if [[ "${orig_file}" == "/etc/systemd/system/restic-backup.timer" ]]; then
                        removed_restic_timer=true
                    fi
                else
                    log_error "Failed to remove NEW file '${orig_file}'."
                    restore_errors=$((restore_errors + 1))
                fi
            fi
        else
            if [[ ! "${orig_hash}" =~ ^[0-9a-f]{64}$ ]]; then
                log_error "Invalid SHA-256 hash '${orig_hash}' in manifest for '${orig_file}' (refusing restore)."
                restore_errors=$((restore_errors + 1))
                continue
            fi
            local backup_source="${backup_dir}${orig_file}"
            if [[ -f "${backup_source}" && ! -L "${backup_source}" ]]; then
                local actual_hash
                actual_hash="$(sha256sum "${backup_source}" | awk '{print $1}')"
                if [[ "${actual_hash}" != "${orig_hash}" ]]; then
                    log_error "Backup integrity check FAILED for '${orig_file}' (expected ${orig_hash}, got ${actual_hash}). Refusing to restore."
                    restore_errors=$((restore_errors + 1))
                    continue
                fi
            fi

            if [[ -f "${backup_source}" || -d "${backup_source}" || -L "${backup_source}" ]]; then
                log_info "Restoring ${orig_file} from backup..."
                mkdir -p "$(dirname "${orig_file}")"
                if ! cp -a "${backup_source}" "${orig_file}"; then
                    log_error "Failed to restore '${orig_file}' from '${backup_source}'."
                    restore_errors=$((restore_errors + 1))
                    continue
                fi
                modified_ok=true
                if [[ ! -L "${orig_file}" ]]; then
                    if ! chmod "${orig_perm}" "${orig_file}"; then
                        log_warn "Failed to restore permissions '${orig_perm}' on '${orig_file}'."
                        restore_errors=$((restore_errors + 1))
                    fi
                    if ! chown "${orig_owner}" "${orig_file}"; then
                        log_warn "Failed to restore ownership '${orig_owner}' on '${orig_file}'."
                        restore_errors=$((restore_errors + 1))
                    fi
                fi
            else
                log_warn "Backup file ${backup_source} not found, skipping."
            fi
        fi

        if [[ "${modified_ok}" == "true" ]]; then
            case "${orig_file}" in
                /etc/ssh/*) touch_ssh=true ;;
                /etc/nginx/*) touch_nginx=true ;;
                /etc/ufw/*) touch_ufw=true ;;
                /etc/sysctl.d/*) touch_sysctl=true ;;
                /etc/fail2ban/*) touch_fail2ban=true ;;
                /etc/audit/*) touch_audit=true ;;
                /etc/systemd/journald.conf.d/*) touch_journald=true ;;
                /etc/dnscrypt-proxy/* | /etc/systemd/system/dnscrypt-proxy.*) touch_dnscrypt=true ;;
                /etc/systemd/resolved.conf.d/* | /etc/resolv.conf) touch_resolved=true ;;
                /etc/NetworkManager/*) touch_nm=true ;;
                /etc/systemd/system/restic-backup.*) touch_restic=true ;;
                /etc/default/apport) touch_apport=true ;;
            esac
        fi
    done < <(tac "${manifest}")

    # Reload/restart only subsystems whose configuration files were actually restored/removed
    if command -v systemctl &> /dev/null; then
        if [[ "${touch_dnscrypt}" == "true" || "${touch_restic}" == "true" || "${touch_ssh}" == "true" || "${touch_apport}" == "true" ]]; then
            systemctl daemon-reload 2> /dev/null || true
        fi
        if [[ "${touch_apport}" == "true" ]]; then
            systemctl unmask apport.service apport-autoreport.timer apport-autoreport.path 2> /dev/null || true
        fi
        if [[ "${touch_ssh}" == "true" ]]; then
            systemctl unmask ssh.socket 2> /dev/null || true
            if command -v sshd &> /dev/null && ! sshd -t; then
                log_error "Restored SSH configuration failed 'sshd -t'; skipping SSH reload."
                restore_errors=$((restore_errors + 1))
            elif _unit_exists "ssh.service"; then
                systemctl reload ssh || {
                    log_error "Failed to reload ssh.service after rollback."
                    restore_errors=$((restore_errors + 1))
                }
            elif _unit_exists "sshd.service"; then
                systemctl reload sshd || {
                    log_error "Failed to reload sshd.service after rollback."
                    restore_errors=$((restore_errors + 1))
                }
            fi
        fi
        if [[ "${touch_nginx}" == "true" ]] && _unit_exists "nginx.service"; then
            if command -v nginx &> /dev/null && ! nginx -t; then
                log_error "Restored Nginx configuration failed 'nginx -t'; skipping Nginx reload."
                restore_errors=$((restore_errors + 1))
            else
                systemctl reload nginx || {
                    log_error "Failed to reload nginx.service after rollback."
                    restore_errors=$((restore_errors + 1))
                }
            fi
        fi
        if [[ "${touch_sysctl}" == "true" ]] && command -v sysctl &> /dev/null; then
            sysctl --system > /dev/null || {
                log_error "Failed to reload kernel parameters via 'sysctl --system' after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_ufw}" == "true" ]] && command -v ufw &> /dev/null; then
            ufw reload > /dev/null || {
                log_error "Failed to reload UFW firewall rules after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_fail2ban}" == "true" ]] && _unit_exists "fail2ban.service"; then
            systemctl restart fail2ban || {
                log_error "Failed to restart fail2ban.service after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_audit}" == "true" ]] && _unit_exists "auditd.service"; then
            systemctl restart auditd || service auditd restart || {
                log_error "Failed to restart auditd after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_journald}" == "true" ]] && _unit_exists "systemd-journald.service"; then
            systemctl restart systemd-journald || {
                log_error "Failed to restart systemd-journald after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_dnscrypt}" == "true" ]] && _unit_exists "dnscrypt-proxy.service"; then
            systemctl restart dnscrypt-proxy.service || {
                log_error "Failed to restart dnscrypt-proxy.service after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_resolved}" == "true" ]] && _unit_exists "systemd-resolved.service"; then
            systemctl restart systemd-resolved || {
                log_error "Failed to restart systemd-resolved after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${touch_nm}" == "true" ]] && _unit_exists "NetworkManager.service"; then
            systemctl reload NetworkManager || {
                log_error "Failed to reload NetworkManager after rollback."
                restore_errors=$((restore_errors + 1))
            }
        fi
        if [[ "${removed_restic_timer}" == "true" ]]; then
            systemctl disable --now restic-backup.timer 2> /dev/null || true
        fi
    fi

    if ((restore_errors > 0)); then
        log_fatal "Rollback completed with ${restore_errors} error(s) from ${backup_dir}."
    fi
    log_success "Rollback completed successfully from ${backup_dir}."
}

# ------------------------------------------------------------------------------
# Configuration Loading & Validation (Safe Data-Only Parser)
# ------------------------------------------------------------------------------
#######################################
# Parses a *.conf file strictly as key=value data WITHOUT executing shell code.
# Validates key names, expands only safe ${HOME}/$HOME references, and assigns
# variables in the current shell scope.
# Arguments:
#   Path to configuration file (.conf)
#######################################
load_config() {
    local config_path="$1"

    if [[ ! -f "${config_path}" ]]; then
        log_fatal "Configuration file not found: ${config_path}"
    fi

    # Enforce strict permissions (0600 or 0400) for real *.conf files
    # (read-only *.example templates checked out from Git are excluded).
    local base_name
    base_name="$(basename "${config_path}")"
    if [[ "${base_name}" != *.example ]]; then
        local perms
        perms="$(stat -c '%a' "${config_path}" 2> /dev/null || echo "")"
        if [[ "${perms}" != "${PERM_SECURE_CONFIG}" && "${perms}" != "400" ]]; then
            log_fatal "Config file '${config_path}' has unsafe permissions '${perms}' (required: ${PERM_SECURE_CONFIG} or 400). Run: chmod ${PERM_SECURE_CONFIG} '${config_path}'"
        fi
    fi

    if ! command -v python3 > /dev/null 2>&1; then
        log_fatal "python3 is required for safe non-executing config parsing (fail-closed)."
    fi

    local parsed_tmp=""
    parsed_tmp="$(mktemp /tmp/lh-conf-parse.XXXXXX)"
    chmod "${PERM_SECURE_CONFIG}" "${parsed_tmp}"
    local parse_rc=0
    python3 - "${config_path}" "${HOME:-}" > "${parsed_tmp}" << 'PYEOF' || parse_rc=$?
import re
import sys

conf_path = sys.argv[1]
home_dir = sys.argv[2]
pat = re.compile(r"^\s*([A-Z_][A-Z0-9_]*)\s*=(.*)$")
forbidden_keys = {
    "PATH", "IFS", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV",
    "SHELLOPTS", "BASHOPTS", "PS4", "HOME", "EUID", "UID", "PWD", "OLDPWD",
    "TMPDIR", "CDPATH", "GLOBIGNORE",
}

with open(conf_path, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, start=1):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            sys.stderr.write(f"ERROR: Invalid config syntax at {conf_path}:{lineno}\n")
            sys.exit(1)
        key, rhs = m.group(1), m.group(2).lstrip()
        if key in forbidden_keys:
            sys.stderr.write(f"ERROR: Forbidden config key '{key}' at {conf_path}:{lineno}\n")
            sys.exit(1)
        if rhs.startswith("'"):
            end = rhs.find("'", 1)
            if end == -1:
                sys.stderr.write(f"ERROR: Unterminated single quote at {conf_path}:{lineno}\n")
                sys.exit(1)
            val = rhs[1:end]
        elif rhs.startswith('"'):
            out = []
            i = 1
            closed = False
            while i < len(rhs):
                ch = rhs[i]
                if ch == "\\" and i + 1 < len(rhs):
                    nxt = rhs[i + 1]
                    if nxt in ('"', "\\", "$", chr(96)):
                        out.append(nxt)
                    else:
                        out.append(ch)
                        out.append(nxt)
                    i += 2
                elif ch == '"':
                    closed = True
                    break
                else:
                    out.append(ch)
                    i += 1
            if not closed:
                sys.stderr.write(f"ERROR: Unterminated double quote at {conf_path}:{lineno}\n")
                sys.exit(1)
            val = "".join(out)
            # Expand only literal ${HOME} / $HOME safely (never arbitrary expressions)
            if home_dir:
                val = val.replace("${HOME}", home_dir).replace("$HOME", home_dir)
        else:
            # Strip trailing inline comment preceded by whitespace
            val = re.split(r"\s+#", rhs, maxsplit=1)[0].rstrip()
        sys.stdout.buffer.write(key.encode("utf-8") + b"\0" + val.encode("utf-8") + b"\0")
PYEOF
    if [[ "${parse_rc}" -ne 0 ]]; then
        rm -f "${parsed_tmp}"
        log_fatal "Failed to safely parse configuration file: ${config_path}"
    fi

    local key val
    while IFS= read -r -d '' key && IFS= read -r -d '' val; do
        printf -v "${key}" '%s' "${val}"
    done < "${parsed_tmp}"
    rm -f "${parsed_tmp}"
    log_info "Configuration loaded safely (data-only parser) from: ${config_path}"
}

#######################################
# Validates whether a given port number is an integer within legal range (1-65535).
# Globals:
#   MIN_VALID_PORT (read)
#   MAX_VALID_PORT (read)
# Arguments:
#   Port value (string or integer)
#   Descriptive port name for error reporting
# Returns:
#   0 on valid port, aborts via log_fatal on error
#######################################
validate_port_number() {
    local port="$1"
    local port_name="$2"

    if ! [[ "${port}" =~ ^[0-9]+$ ]]; then
        log_fatal "Invalid ${port_name}: '${port}' is not an integer."
    fi

    if ((port < MIN_VALID_PORT || port > MAX_VALID_PORT)); then
        log_fatal "${port_name} (${port}) must be between ${MIN_VALID_PORT} and ${MAX_VALID_PORT}."
    fi
}

# ------------------------------------------------------------------------------
# Administrative User Resolution
# ------------------------------------------------------------------------------
#######################################
# Dynamically resolves the TARGET_ADMIN_USER based on existing system accounts.
# Enforces the invariant:
# - If only root (UID 0) exists, strictly designates TARGET_ADMIN_USER="secadmin".
# - If non-root accounts exist, preserves the existing username (designated INITIAL_USER
#   or the first discovered non-root UID >= 1000).
# Globals:
#   TARGET_ADMIN_USER (read, modified, exported)
#   INITIAL_USER (read optional)
# Arguments:
#   Optional path to passwd file (defaults to /etc/passwd for production)
# Outputs:
#   Log message indicating designated administrator
#######################################
resolve_target_admin_user() {
    local passwd_file="${1:-/etc/passwd}"
    local non_root_users=()
    local u uid

    if [[ -f "${passwd_file}" ]]; then
        while IFS=: read -r u _ uid _ _ _ _; do
            if [[ -n "${uid}" && "${uid}" =~ ^[0-9]+$ ]] && ((uid >= UID_MIN_NON_ROOT && uid != UID_NOBODY)); then
                non_root_users+=("${u}")
            fi
        done < "${passwd_file}"
    fi

    if [[ "${#non_root_users[@]}" -eq 0 ]]; then
        TARGET_ADMIN_USER="${DEFAULT_ADMIN_USER}"
        log_info "Single root user detected. Designating administrator: ${TARGET_ADMIN_USER}"
    else
        # Non-root user(s) exist on the system
        if [[ -n "${INITIAL_USER:-}" && "${INITIAL_USER}" != "root" ]] && [[ " ${non_root_users[*]} " =~ [[:space:]]${INITIAL_USER}[[:space:]] ]]; then
            TARGET_ADMIN_USER="${INITIAL_USER}"
            log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as administrator."
        elif [[ -n "${TARGET_ADMIN_USER:-}" ]] && [[ " ${non_root_users[*]} " =~ [[:space:]]${TARGET_ADMIN_USER}[[:space:]] ]]; then
            log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as administrator."
        else
            TARGET_ADMIN_USER="${non_root_users[0]}"
            log_info "Retaining existing non-root user '${TARGET_ADMIN_USER}' as administrator."
        fi
    fi
    export TARGET_ADMIN_USER
}

#######################################
# Audits and validates configuration parameters loaded from server.conf.
# Enforces anti-lockout invariants (valid SSH pubkey, valid port bounds, FQDN).
# Globals:
#   TARGET_ADMIN_USER, TARGET_SSH_PORT, INITIAL_SSH_PORT, SSH_PORT
#   TARGET_ADMIN_SSH_PUBKEY, TARGET_ADMIN_SSH_PUBKEY_FILE
#   TARGET_HOSTNAME, PRIMARY_DOMAIN, NGINX_BACKEND_PORT
# Arguments:
#   None
# Returns:
#   0 on success, aborts via log_fatal on validation violation
#######################################
validate_config() {
    log_info "Validating configuration settings..."

    # Validate TARGET_ADMIN_USER
    if [[ -z "${TARGET_ADMIN_USER:-}" ]]; then
        log_fatal "TARGET_ADMIN_USER is empty. A non-root admin user must be specified."
    fi
    if [[ "${TARGET_ADMIN_USER}" == "root" ]]; then
        log_fatal "TARGET_ADMIN_USER cannot be 'root'. A dedicated administrator must be defined."
    fi
    if ! [[ "${TARGET_ADMIN_USER}" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
        log_fatal "Invalid username format for TARGET_ADMIN_USER: ${TARGET_ADMIN_USER}"
    fi

    # Resolve and validate SSH connection ports
    SSH_PORT="${SSH_PORT:-${CONNECT_SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    validate_port_number "${SSH_PORT}" "SSH_PORT"
    INITIAL_SSH_PORT="${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}"
    validate_port_number "${INITIAL_SSH_PORT}" "INITIAL_SSH_PORT"

    # Validate TARGET_SSH_PORT
    validate_port_number "${TARGET_SSH_PORT:-}" "TARGET_SSH_PORT"
    if ((TARGET_SSH_PORT == PORT_SSH_DEFAULT)); then
        log_fatal "Anti-Lockout: TARGET_SSH_PORT cannot be standard port ${PORT_SSH_DEFAULT}."
    fi
    if ((TARGET_SSH_PORT == PORT_HTTP || TARGET_SSH_PORT == PORT_HTTPS)); then
        log_fatal "TARGET_SSH_PORT (${TARGET_SSH_PORT}) cannot conflict with Web ports (${PORT_HTTP}, ${PORT_HTTPS})."
    fi
    if ((TARGET_SSH_PORT >= EPHEMERAL_PORT_MIN && TARGET_SSH_PORT <= EPHEMERAL_PORT_MAX)); then
        log_fatal "TARGET_SSH_PORT (${TARGET_SSH_PORT}) is inside ephemeral range (${EPHEMERAL_PORT_MIN}-${EPHEMERAL_PORT_MAX})."
    fi

    # Validate Public Key Presence (Anti-Lockout)
    local pubkey_present=false
    if [[ -n "${TARGET_ADMIN_SSH_PUBKEY:-}" ]]; then
        if [[ "${TARGET_ADMIN_SSH_PUBKEY}" =~ ^(ssh-(ed25519|rsa)|ecdsa-sha2-) ]]; then
            pubkey_present=true
        else
            log_fatal "TARGET_ADMIN_SSH_PUBKEY does not appear to be a valid OpenSSH public key."
        fi
    elif [[ -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" ]]; then
        if [[ -f "${TARGET_ADMIN_SSH_PUBKEY_FILE}" ]]; then
            pubkey_present=true
        else
            log_fatal "TARGET_ADMIN_SSH_PUBKEY_FILE (${TARGET_ADMIN_SSH_PUBKEY_FILE}) does not exist."
        fi
    fi

    if [[ "${pubkey_present}" != "true" ]]; then
        log_fatal "Anti-Lockout Safeguard: No valid public key found in TARGET_ADMIN_SSH_PUBKEY or TARGET_ADMIN_SSH_PUBKEY_FILE. Refusing to harden SSH."
    fi

    # Validate Hostname and Domain
    if [[ -z "${TARGET_HOSTNAME:-}" ]]; then
        log_fatal "TARGET_HOSTNAME cannot be empty."
    fi
    if [[ -z "${PRIMARY_DOMAIN:-}" ]]; then
        log_fatal "PRIMARY_DOMAIN cannot be empty."
    fi

    # Validate Nginx Backend Port
    validate_port_number "${NGINX_BACKEND_PORT:-}" "NGINX_BACKEND_PORT"

    # Validate Host Nginx Reverse Proxy Toggle
    ENABLE_HOST_NGINX="${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}"
    if [[ "${ENABLE_HOST_NGINX}" != "true" && "${ENABLE_HOST_NGINX}" != "false" ]]; then
        log_fatal "ENABLE_HOST_NGINX must be 'true' or 'false' (got '${ENABLE_HOST_NGINX}')."
    fi

    # Default fallbacks for optional parameters
    TARGET_TIMEZONE="${TARGET_TIMEZONE:-UTC}"
    JOURNALD_MAX_USE="${JOURNALD_MAX_USE:-${DEFAULT_JOURNALD_MAX_USE}}"
    BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-${DEFAULT_BACKUP_RETENTION_DAYS}}"
    ENABLE_IP_FORWARDING="${ENABLE_IP_FORWARDING:-false}"
    if [[ "${ENABLE_IP_FORWARDING}" != "true" && "${ENABLE_IP_FORWARDING}" != "false" ]]; then
        log_fatal "ENABLE_IP_FORWARDING must be 'true' or 'false' (got '${ENABLE_IP_FORWARDING}')."
    fi
    RP_FILTER_MODE="${RP_FILTER_MODE:-auto}"
    case "${RP_FILTER_MODE}" in
        strict | loose | auto) ;;
        *)
            log_fatal "RP_FILTER_MODE must be 'strict', 'loose', or 'auto' (got '${RP_FILTER_MODE}')."
            ;;
    esac
    DOH_LISTEN_PORT="${DOH_LISTEN_PORT:-${PORT_DNS_PLAINTEXT}}"
    TEST_EXTERNAL_DNS_IP="${TEST_EXTERNAL_DNS_IP:-${DEFAULT_TEST_EXTERNAL_DNS_IP}}"
    ALLOW_PASSWORDLESS_SUDO="${ALLOW_PASSWORDLESS_SUDO:-${DEFAULT_ALLOW_PASSWORDLESS_SUDO}}"
    if [[ "${ALLOW_PASSWORDLESS_SUDO}" != "true" && "${ALLOW_PASSWORDLESS_SUDO}" != "false" ]]; then
        log_fatal "ALLOW_PASSWORDLESS_SUDO must be 'true' or 'false' (got '${ALLOW_PASSWORDLESS_SUDO}')."
    fi

    TARGET_ADMIN_PASSWORD_HASH="${TARGET_ADMIN_PASSWORD_HASH:-}"
    if [[ -n "${TARGET_ADMIN_PASSWORD_HASH}" ]]; then
        if [[ ! "${TARGET_ADMIN_PASSWORD_HASH}" =~ ^\$(6|y)[$][^[:space:]:$]+([$][^[:space:]:$]+)+$ ]]; then
            log_fatal "TARGET_ADMIN_PASSWORD_HASH must be a valid SHA-512 (\$6\$...) or yescrypt (\$y\$...) password hash (generated via 'openssl passwd -6' or 'mkpasswd -m sha-512')."
        fi
    fi

    SSH_ALLOW_TCP_FORWARDING="${SSH_ALLOW_TCP_FORWARDING:-${DEFAULT_SSH_ALLOW_TCP_FORWARDING}}"
    case "${SSH_ALLOW_TCP_FORWARDING}" in
        true) SSH_ALLOW_TCP_FORWARDING="yes" ;;
        false) SSH_ALLOW_TCP_FORWARDING="no" ;;
        yes | no | local) ;;
        *)
            log_fatal "SSH_ALLOW_TCP_FORWARDING must be 'no', 'local', or 'yes' (got '${SSH_ALLOW_TCP_FORWARDING}')."
            ;;
    esac

    PROTECT_UFW_APT_PIN="${PROTECT_UFW_APT_PIN:-${DEFAULT_PROTECT_UFW_APT_PIN}}"
    if [[ "${PROTECT_UFW_APT_PIN}" != "true" && "${PROTECT_UFW_APT_PIN}" != "false" ]]; then
        log_fatal "PROTECT_UFW_APT_PIN must be 'true' or 'false' (got '${PROTECT_UFW_APT_PIN}')."
    fi

    FAIL2BAN_BANACTION="${FAIL2BAN_BANACTION:-${DEFAULT_FAIL2BAN_BANACTION}}"
    case "${FAIL2BAN_BANACTION}" in
        ufw | nftables-multiport | iptables-multiport) ;;
        *)
            log_fatal "FAIL2BAN_BANACTION must be 'ufw', 'nftables-multiport', or 'iptables-multiport' (got '${FAIL2BAN_BANACTION}')."
            ;;
    esac

    FAIL2BAN_ENABLE_NGINX_JAILS="${FAIL2BAN_ENABLE_NGINX_JAILS:-${DEFAULT_FAIL2BAN_ENABLE_NGINX_JAILS}}"
    case "${FAIL2BAN_ENABLE_NGINX_JAILS}" in
        auto | true | false) ;;
        *)
            log_fatal "FAIL2BAN_ENABLE_NGINX_JAILS must be 'auto', 'true', or 'false' (got '${FAIL2BAN_ENABLE_NGINX_JAILS}')."
            ;;
    esac

    log_success "Configuration validation passed successfully."
}

# ------------------------------------------------------------------------------
# Network and Interface Helpers
# ------------------------------------------------------------------------------
detect_wan_interface() {
    local wan_iface
    wan_iface="$(ip route show default 2> /dev/null | awk '{print $5}' | head -n1)"
    if [[ -z "${wan_iface}" ]]; then
        wan_iface="$(ip link show | grep 'state UP' | awk -F': ' '{print $2}' | grep -v '^lo' | head -n1)"
    fi
    if [[ -z "${wan_iface}" ]]; then
        log_fatal "Unable to detect default WAN network interface."
    fi
    echo "${wan_iface}"
}

count_physical_interfaces() {
    # Count physical or virtual Ethernet interfaces in state UP
    ip link show | grep -E '^[0-9]+: (eth|en|ens|enp|eno)' | grep -c 'state UP' || echo "1"
}

is_port_in_use() {
    local port="$1"
    ss -tulpn | grep -Eq ":${port}\b"
}

#######################################
# Detects whether a TCP listening port is occupied by a non-Nginx process.
# Globals:
#   None
# Arguments:
#   TCP port number to inspect
#   Optional path to an 'ss -H -ltnp' snapshot file (for testing)
# Outputs:
#   Occupying process name to stdout if a non-Nginx listener owns the port
# Returns:
#   0 if occupied by an external (non-Nginx) process, 1 otherwise
#######################################
get_external_tcp_port_owner() {
    local port="$1"
    local snapshot_file="${2:-}"
    local ss_output=""

    if [[ -n "${snapshot_file}" ]]; then
        if [[ ! -f "${snapshot_file}" ]]; then
            return 1
        fi
        ss_output="$(< "${snapshot_file}")"
    elif command -v ss &> /dev/null; then
        ss_output="$(ss -H -ltnp 2> /dev/null || true)"
    else
        return 1
    fi

    if [[ -z "${ss_output}" ]]; then
        return 1
    fi

    awk -v port="${port}" '
        $1 == "LISTEN" {
            addr = $4
            n = length(port)
            if (length(addr) > n && substr(addr, length(addr) - n) == ":" port) {
                if (index($0, "\"nginx\"") == 0) {
                    proc = "external process"
                    idx = index($0, "users:((\"")
                    if (idx > 0) {
                        rest = substr($0, idx + 9)
                        q = index(rest, "\"")
                        if (q > 1) {
                            proc = substr(rest, 1, q - 1)
                        }
                    }
                    print proc
                    found = 1
                    exit 0
                }
            }
        }
        END {
            if (!found) {
                exit 1
            }
        }
    ' <<< "${ss_output}"
}

#######################################
# Applies idempotent UFW rules blocking outbound plaintext DNS (port 53) on WAN
# while allowing configured DoH bootstrap resolvers and optional cloud DNS IP.
# Globals:
#   DOH_BOOTSTRAP_RESOLVERS, DEFAULT_BOOTSTRAP_RESOLVERS, ALLOW_CLOUD_DNS_IP,
#   PORT_DNS_PLAINTEXT
# Arguments:
#   Optional WAN interface name (auto-detected if omitted)
#######################################
apply_doh_egress_ufw_rules() {
    local wan_iface="${1:-}"
    if [[ -z "${wan_iface}" ]]; then
        wan_iface="$(detect_wan_interface)"
    fi

    local bootstrap_list="${DOH_BOOTSTRAP_RESOLVERS:-${DEFAULT_BOOTSTRAP_RESOLVERS}}"

    # Remove existing matching rules first to keep repeated phase runs idempotent
    ufw delete deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto udp &> /dev/null || true
    ufw delete deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto tcp &> /dev/null || true

    for resolver in ${bootstrap_list//,/ }; do
        local res_ip="${resolver%%:*}"
        [[ -z "${res_ip}" ]] && continue
        ufw delete allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto udp &> /dev/null || true
        ufw delete allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto tcp &> /dev/null || true
    done

    if [[ -n "${ALLOW_CLOUD_DNS_IP:-}" ]]; then
        ufw delete allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto udp &> /dev/null || true
        ufw delete allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto tcp &> /dev/null || true
    fi

    # Add deny-out rules first so subsequent 'ufw insert 1' rules always have rule #1 present
    ufw deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto udp comment "Block outbound plaintext DNS UDP"
    ufw deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto tcp comment "Block outbound plaintext DNS TCP"

    for resolver in ${bootstrap_list//,/ }; do
        local res_ip="${resolver%%:*}"
        [[ -z "${res_ip}" ]] && continue
        ufw insert 1 allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto udp comment "Allow DoH bootstrap UDP" 2> /dev/null || true
        ufw insert 1 allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto tcp comment "Allow DoH bootstrap TCP" 2> /dev/null || true
    done

    if [[ -n "${ALLOW_CLOUD_DNS_IP:-}" ]]; then
        log_info "Allowing plaintext DNS egress exception for cloud DNS IP: ${ALLOW_CLOUD_DNS_IP}"
        ufw insert 1 allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto udp comment "Allow Cloud DNS" 2> /dev/null || true
        ufw insert 1 allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto tcp comment "Allow Cloud DNS" 2> /dev/null || true
    fi

    ufw reload
}

# ------------------------------------------------------------------------------
# DNS Resilience Helpers (Ubuntu LTS)
# ------------------------------------------------------------------------------
ensure_functional_dns() {
    local dns_healthy=true
    local resolv_conf="${1:-/etc/resolv.conf}"

    # Check if /etc/resolv.conf is pointing to loopback while dnscrypt-proxy is NOT active
    if grep -Eq '^[[:space:]]*nameserver[[:space:]]+(127\.0\.0\.1|::1)\b' "${resolv_conf}" 2> /dev/null; then
        if ! systemctl is-active --quiet dnscrypt-proxy 2> /dev/null; then
            log_warn "Detected loopback nameserver in ${resolv_conf} but dnscrypt-proxy is inactive."
            dns_healthy=false
        fi
    fi

    # Test if external DNS resolution actually works
    if [[ "${dns_healthy}" == "true" ]]; then
        if ! getent ahosts archive.ubuntu.com &> /dev/null \
            && ! getent ahosts security.ubuntu.com &> /dev/null; then
            dns_healthy=false
        fi
    fi

    if [[ "${dns_healthy}" != "true" ]]; then
        log_warn "DNS resolution is non-functional. Applying high-availability bootstrap DNS..."
        backup_config_file "${resolv_conf}"

        # If /etc/resolv.conf is a symlink, remove it to write directly
        if [[ -L "${resolv_conf}" ]]; then
            rm -f "${resolv_conf}"
        fi

        local bootstrap_list="${DOH_BOOTSTRAP_RESOLVERS:-${DEFAULT_BOOTSTRAP_RESOLVERS}}"
        local new_resolv=""
        for resolver in ${bootstrap_list//,/ }; do
            local res_ip="${resolver%%:*}"
            if [[ -n "${res_ip}" ]]; then
                new_resolv="${new_resolv}nameserver ${res_ip}\n"
            fi
        done

        printf "%boptions timeout:2 attempts:3 rotate\n" "${new_resolv}" > "${resolv_conf}"
        chmod "${PERM_PUBLIC_CONFIG}" "${resolv_conf}"
        log_success "Bootstrap nameservers applied to ${resolv_conf}."
    fi

    # Protect against NetworkManager immediately overwriting /etc/resolv.conf during package upgrades
    if systemctl is-active --quiet NetworkManager 2> /dev/null; then
        local nm_conf_dir="/etc/NetworkManager/conf.d"
        local nm_dns_conf="${nm_conf_dir}/99-hardening-dns.conf"
        if [[ ! -f "${nm_dns_conf}" ]]; then
            mkdir -p "${nm_conf_dir}"
            cat << 'EOF' > "${nm_dns_conf}"
[main]
dns=none
EOF
            chmod "${PERM_PUBLIC_CONFIG}" "${nm_dns_conf}"
            systemctl reload NetworkManager 2> /dev/null || true
            log_info "Protected ${resolv_conf} against NetworkManager overwrite."
        fi
    fi
}

#######################################
# Waits for package manager locks (/var/lib/dpkg/lock-frontend, etc.) to release
# on Ubuntu systems, preventing collisions with background apt/unattended-upgrades.
# Globals:
#   APT_LOCK_TIMEOUT_SEC (read)
# Arguments:
#   Optional max wait seconds (default: ${APT_LOCK_TIMEOUT_SEC:-60})
# Outputs:
#   Log notices if waiting
# Returns:
#   0 on success
#######################################
wait_for_apt_lock() {
    if ! command -v apt-get > /dev/null 2>&1; then
        return 0
    fi

    local max_wait="${1:-${APT_LOCK_TIMEOUT_SEC:-60}}"
    local extended_wait
    extended_wait=$((max_wait + APT_LOCK_GRACE_TIMEOUT_SEC))
    local waited=0
    local sleep_step=2
    local grace_signaled=false

    while true; do
        local lock_held=false

        if pgrep -f "(apt-get|dpkg|unattended-upgrade|apt\.systemd\.daily)" > /dev/null 2>&1; then
            lock_held=true
        elif command -v fuser > /dev/null 2>&1; then
            if fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock > /dev/null 2>&1; then
                lock_held=true
            fi
        fi

        if [[ "${lock_held}" == "false" ]]; then
            break
        fi

        if ((waited >= extended_wait)); then
            log_fatal "Timed out after ${extended_wait}s waiting for apt/dpkg locks to clear; aborting to prevent dpkg database corruption."
        fi

        if ((waited >= max_wait)) && [[ "${grace_signaled}" == "false" ]]; then
            log_warn "Timeout (${max_wait}s) waiting for apt/dpkg lock. Gracefully stopping background update services (SIGTERM)..."
            systemctl stop unattended-upgrades.service apt-daily.service apt-daily-upgrade.service 2> /dev/null || true
            pkill -TERM -f "unattended-upgrade" 2> /dev/null || true
            grace_signaled=true
        fi

        if ((waited == 0)); then
            log_info "Package manager lock held by background process (e.g. unattended-upgrades). Waiting..."
        fi

        sleep "${sleep_step}"
        waited=$((waited + sleep_step))
    done

    DEBIAN_FRONTEND=noninteractive dpkg --configure -a 2> /dev/null || true
}

#######################################
# Evaluates available RAM and swap space, automatically creating an emergency
# swapfile if system RAM < MEM_LOW_THRESHOLD_MB (3 GB) and swap < SWAP_MIN_THRESHOLD_MB (512 MB).
# Globals:
#   MEM_LOW_THRESHOLD_MB (read)
#   SWAP_MIN_THRESHOLD_MB (read)
#   SWAP_AUTO_SIZE_MB (read)
#   PERM_SWAP_FILE (read)
# Arguments:
#   None
# Outputs:
#   Log notices
# Returns:
#   0 on success
#######################################
ensure_sufficient_swap() {
    local mem_total_kb
    mem_total_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2> /dev/null || echo "0")"
    local swap_total_kb
    swap_total_kb="$(awk '/SwapTotal:/ {print $2}' /proc/meminfo 2> /dev/null || echo "0")"

    local mem_total_mb
    mem_total_mb=$((mem_total_kb / 1024))
    local swap_total_mb
    swap_total_mb=$((swap_total_kb / 1024))

    if ((mem_total_mb < MEM_LOW_THRESHOLD_MB && swap_total_mb < SWAP_MIN_THRESHOLD_MB)); then
        local swap_file="/swapfile"
        log_info "Low system memory detected (${mem_total_mb} MB) with minimal swap (${swap_total_mb} MB)."
        if [[ -f "${swap_file}" ]] && swapon --show=NAME 2> /dev/null | grep -qw "${swap_file}"; then
            log_info "Existing swapfile ${swap_file} is already active."
            return 0
        fi

        log_info "Creating automated ${SWAP_AUTO_SIZE_MB} MB swapfile at ${swap_file} to ensure package operations stability..."
        if command -v fallocate &> /dev/null; then
            fallocate -l "${SWAP_AUTO_SIZE_MB}M" "${swap_file}" 2> /dev/null \
                || dd if=/dev/zero of="${swap_file}" bs=1M count="${SWAP_AUTO_SIZE_MB}" status=none
        else
            dd if=/dev/zero of="${swap_file}" bs=1M count="${SWAP_AUTO_SIZE_MB}" status=none
        fi

        chmod "${PERM_SWAP_FILE}" "${swap_file}"
        mkswap "${swap_file}" > /dev/null 2>&1
        swapon "${swap_file}" 2> /dev/null || true

        # Persist in /etc/fstab if not already present
        local fstab_file="/etc/fstab"
        if [[ -f "${fstab_file}" ]] && ! grep -q "^${swap_file} " "${fstab_file}"; then
            backup_config_file "${fstab_file}"
            append_line_safely "${fstab_file}" "${swap_file} none swap sw 0 0"
            log_info "Appended ${swap_file} mount entry to ${fstab_file}."
        fi

        log_success "Automated ${SWAP_AUTO_SIZE_MB} MB swapfile successfully provisioned and enabled."
    fi
}
