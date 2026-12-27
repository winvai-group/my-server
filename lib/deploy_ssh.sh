#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/deploy_ssh.sh
# Purpose: SSH/SCP transport, host-key cleanup, TCP port/key auth probing, and
#          SSH_ASKPASS setup helpers for deploy.sh.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_LINUX_HARDENING_DEPLOY_SSH_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_DEPLOY_SSH_LOADED=1

# Ensure constants and common helpers are loaded when sourced standalone
_DEPLOY_SSH_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${_DEPLOY_SSH_LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${_DEPLOY_SSH_LIB_DIR}/common.sh"

cleanup_stale_hostkeys() {
    if [[ -f "${HOME}/.ssh/known_hosts" && -n "${SERVER_IP:-}" ]]; then
        ssh-keygen -R "${SERVER_IP}" > /dev/null 2>&1 || true
        if [[ -n "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${TARGET_SSH_PORT}" > /dev/null 2>&1 || true
        fi
        if [[ -n "${CONNECT_PORT:-}" && "${CONNECT_PORT}" != "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${CONNECT_PORT}" > /dev/null 2>&1 || true
        fi
        if [[ -n "${INITIAL_SSH_PORT:-}" && "${INITIAL_SSH_PORT}" != "${TARGET_SSH_PORT:-}" ]]; then
            ssh-keygen -R "[${SERVER_IP}]:${INITIAL_SSH_PORT}" > /dev/null 2>&1 || true
        fi
    fi
}

reset_control_socket() {
    local target_user="${1:-${CONNECT_USER:-${INITIAL_USER:-unknown}}}"
    if [[ -n "${CM_SOCK:-}" && -S "${CM_SOCK}" ]]; then
        ssh -O exit -o "ControlPath=${CM_SOCK}" "${target_user}@${SERVER_IP:-unknown}" 2> /dev/null || true
        rm -f "${CM_SOCK}" 2> /dev/null || true
    fi
}

probe_tcp_port() {
    local host="$1"
    local port="$2"
    local probe_timeout="${3:-${SSH_BANNER_PROBE_TIMEOUT_SEC}}"

    # Require an actual SSH- protocol banner so transparent NAT/WSL2 TCP proxies
    # cannot falsely report closed ports as active SSH endpoints.
    if command -v python3 &> /dev/null; then
        python3 -c '
import socket
import sys
host, port, timeout_s = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
try:
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        banner = sock.recv(16)
        sys.exit(0 if banner.startswith(b"SSH-") else 1)
except Exception:
    sys.exit(1)
' "${host}" "${port}" "${probe_timeout}" > /dev/null 2>&1
        return $?
    fi

    # Fallback when python3 is unavailable locally: verify SSH- banner via /dev/tcp
    # shellcheck disable=SC2016 # Child bash expands $1/$2/$3 positional args safely
    timeout "${probe_timeout}s" bash -c '
        exec 3<>"/dev/tcp/$1/$2" || exit 1
        IFS= read -r -t "$3" -n 4 banner <&3 || exit 1
        exec 3<&-
        [[ "${banner}" == "SSH-" ]]
    ' _ "${host}" "${port}" "${probe_timeout}" 2> /dev/null
}

resolve_ssh_key_file() {
    local key_file="${INITIAL_SSH_KEY_PATH:-}"
    if [[ -z "${key_file}" || ! -f "${key_file}" ]]; then
        if [[ -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE%.pub}" ]]; then
            key_file="${TARGET_ADMIN_SSH_PUBKEY_FILE%.pub}"
        elif [[ -f "${HOME}/.ssh/id_ed25519" ]]; then
            key_file="${HOME}/.ssh/id_ed25519"
        fi
    fi
    if [[ -n "${key_file}" && -f "${key_file}" ]]; then
        echo "${key_file}"
    fi
}

# Safely splits SSH_EXTRA_OPTS via Python shlex.split (zero unquoted word splitting)
# and appends each token to the named nameref array.
append_ssh_extra_opts() {
    local -n _target_opts="$1"
    local raw_opts="${2:-}"

    if [[ -z "${raw_opts}" ]]; then
        _target_opts+=(-o "StrictHostKeyChecking=yes")
        return 0
    fi

    if ! command -v python3 > /dev/null 2>&1; then
        log_fatal "python3 is required to safely parse SSH_EXTRA_OPTS without shell word splitting."
    fi

    local parsed=()
    mapfile -d '' -t parsed < <(
        python3 - "${raw_opts}" << 'PYEOF'
import shlex
import sys
for tok in shlex.split(sys.argv[1]):
    sys.stdout.buffer.write(tok.encode("utf-8") + b"\0")
PYEOF
    )
    _target_opts+=("${parsed[@]}")
}

probe_ssh_key_auth() {
    local host="$1"
    local port="$2"
    local user="$3"
    local key_file="${4:-}"

    local probe_opts=(
        -p "${port}"
        -o "BatchMode=yes"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ServerAliveInterval=${SSH_CLIENT_KEEPALIVE_INTERVAL_SEC}"
        -o "ServerAliveCountMax=${SSH_CLIENT_KEEPALIVE_COUNT_MAX}"
    )

    append_ssh_extra_opts probe_opts "${SSH_EXTRA_OPTS:-}"

    if [[ -n "${key_file}" && -f "${key_file}" ]]; then
        probe_opts+=(-i "${key_file}")
    fi

    timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh "${probe_opts[@]}" "${user}@${host}" "uname -srm" > /dev/null 2>&1
}

setup_auth_wrapper() {
    # Skip password prompt on detected repeat runs or key/interactive auth
    if [[ "${IS_REPEAT_RUN:-false}" == "true" ]]; then
        return 0
    fi

    # If password authentication is used, prepare SSH_ASKPASS without embedding secret in file
    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]]; then
        local active_user="${CONNECT_USER:-${INITIAL_USER}}"
        if [[ -z "${INITIAL_PASSWORD:-}" ]]; then
            echo -n "Enter initial SSH password for ${active_user}@${SERVER_IP}: "
            read -r -s INITIAL_PASSWORD
            echo ""
        fi

        if [[ -z "${SUDO_PASSWORD:-}" ]]; then
            SUDO_PASSWORD="${INITIAL_PASSWORD}"
        fi

        local old_umask
        old_umask="$(umask)"
        umask 077
        ASKPASS_SCRIPT="$(mktemp /tmp/deploy-askpass.XXXXXX)"
        cat << 'EOF' > "${ASKPASS_SCRIPT}"
#!/bin/sh
printf '%s\n' "${DEPLOY_ASKPASS_SECRET:-}"
EOF
        chmod "${PERM_OWNER_EXEC}" "${ASKPASS_SCRIPT}"
        umask "${old_umask}"
    fi
}

run_remote_ssh() {
    local cmd="$1"
    local timeout_val="${2:-${SSH_COMMAND_TIMEOUT_SEC}}"
    local active_port="${CONNECT_PORT:-${SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
    local ssh_opts=(
        -p "${active_port}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ServerAliveInterval=${SSH_CLIENT_KEEPALIVE_INTERVAL_SEC}"
        -o "ServerAliveCountMax=${SSH_CLIENT_KEEPALIVE_COUNT_MAX}"
        -o "ControlMaster=auto"
        -o "ControlPath=${CM_SOCK}"
        -o "ControlPersist=${SSH_CONTROL_PERSIST_SEC}"
    )

    append_ssh_extra_opts ssh_opts "${SSH_EXTRA_OPTS:-}"

    local key_file
    key_file="$(resolve_ssh_key_file)"
    if [[ -n "${key_file}" ]]; then
        ssh_opts+=(-i "${key_file}")
    fi

    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && command -v sshpass &> /dev/null; then
        # Export in subshell so secret never appears in /proc/<pid>/cmdline argv of 'env'
        # shellcheck disable=SC2030,SC2031
        (
            export SSHPASS="${INITIAL_PASSWORD}"
            exec timeout "${timeout_val}s" sshpass -e ssh "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
        )
    elif [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && [[ -n "${ASKPASS_SCRIPT:-}" ]]; then
        # shellcheck disable=SC2030,SC2031
        (
            export DISPLAY="dummy:0"
            export SSH_ASKPASS="${ASKPASS_SCRIPT}"
            export SSH_ASKPASS_REQUIRE="force"
            export DEPLOY_ASKPASS_SECRET="${INITIAL_PASSWORD}"
            exec timeout "${timeout_val}s" ssh "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
        )
    else
        timeout "${timeout_val}s" ssh -o "BatchMode=yes" "${ssh_opts[@]}" "${active_user}@${SERVER_IP}" "${cmd}"
    fi
}

run_remote_ssh_with_stdin() {
    local stdin_data="$1"
    local cmd="$2"
    local timeout_val="${3:-${SSH_COMMAND_TIMEOUT_SEC}}"

    printf '%s\n' "${stdin_data}" | run_remote_ssh "${cmd}" "${timeout_val}"
}

run_remote_scp() {
    local src="$1"
    local dst="$2"
    local timeout_val="${3:-${DEPLOY_UPLOAD_TIMEOUT_SEC}}"
    local active_port="${CONNECT_PORT:-${SSH_PORT:-${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}}}"
    local active_user="${CONNECT_USER:-${INITIAL_USER:-root}}"
    local scp_opts=(
        -P "${active_port}"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ServerAliveInterval=${SSH_CLIENT_KEEPALIVE_INTERVAL_SEC}"
        -o "ServerAliveCountMax=${SSH_CLIENT_KEEPALIVE_COUNT_MAX}"
        -o "ControlPath=${CM_SOCK}"
    )

    append_ssh_extra_opts scp_opts "${SSH_EXTRA_OPTS:-}"

    local key_file
    key_file="$(resolve_ssh_key_file)"
    if [[ -n "${key_file}" ]]; then
        scp_opts+=(-i "${key_file}")
    fi

    if [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && command -v sshpass &> /dev/null; then
        # Export in subshell so secret never appears in /proc/<pid>/cmdline argv of 'env'
        # shellcheck disable=SC2030,SC2031
        (
            export SSHPASS="${INITIAL_PASSWORD}"
            exec timeout "${timeout_val}s" sshpass -e scp "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
        )
    elif [[ "${INITIAL_AUTH_METHOD}" == "password" ]] && [[ -n "${ASKPASS_SCRIPT:-}" ]]; then
        # shellcheck disable=SC2030,SC2031
        (
            export DISPLAY="dummy:0"
            export SSH_ASKPASS="${ASKPASS_SCRIPT}"
            export SSH_ASKPASS_REQUIRE="force"
            export DEPLOY_ASKPASS_SECRET="${INITIAL_PASSWORD}"
            exec timeout "${timeout_val}s" scp "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
        )
    else
        timeout "${timeout_val}s" scp -o "BatchMode=yes" "${scp_opts[@]}" "${src}" "${active_user}@${SERVER_IP}:${dst}"
    fi
}
