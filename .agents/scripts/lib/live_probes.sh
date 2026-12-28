#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/live_probes.sh
# Purpose: Non-destructive external SSH banner, key-resolution, and TCP
#          forwarding probe helpers for verify-live-server.sh.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_LIVE_PROBES_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_LIVE_PROBES_LOADED=1

probe_ssh_banner() {
    local host="$1"
    local port="$2"
    local timeout_s="${3:-${SSH_BANNER_PROBE_TIMEOUT_SEC}}"

    if command -v python3 > /dev/null 2>&1; then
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
' "${host}" "${port}" "${timeout_s}" > /dev/null 2>&1
        return $?
    fi

    # shellcheck disable=SC2016
    timeout "${timeout_s}s" bash -c '
        exec 3<>"/dev/tcp/$1/$2" || exit 1
        IFS= read -r -t "$3" -n 4 banner <&3 || exit 1
        exec 3<&-
        [[ "${banner}" == "SSH-" ]]
    ' _ "${host}" "${port}" "${timeout_s}" 2> /dev/null
}

resolve_live_key_file() {
    local key_file="${INITIAL_SSH_KEY_PATH:-}"
    key_file="${key_file/#\~/${HOME}}"
    if [[ -z "${key_file}" || ! -f "${key_file}" ]]; then
        local pubkey_file="${TARGET_ADMIN_SSH_PUBKEY_FILE:-}"
        pubkey_file="${pubkey_file/#\~/${HOME}}"
        if [[ -n "${pubkey_file}" && -f "${pubkey_file%.pub}" ]]; then
            key_file="${pubkey_file%.pub}"
        elif [[ -f "${HOME}/.ssh/id_ed25519" ]]; then
            key_file="${HOME}/.ssh/id_ed25519"
        fi
    fi
    if [[ -n "${key_file}" && -f "${key_file}" ]]; then
        echo "${key_file}"
    fi
}

build_live_ssh_opts() {
    local port="$1"
    local key_file="${2:-}"
    local opts=(
        -p "${port}"
        -o "BatchMode=yes"
        -o "ConnectTimeout=${CONNECT_TIMEOUT_SEC}"
        -o "ControlMaster=no"
        -o "ControlPath=none"
    )
    if [[ -n "${SSH_EXTRA_OPTS:-}" ]]; then
        if ! command -v python3 > /dev/null 2>&1; then
            echo "ERROR: python3 is required to safely parse SSH_EXTRA_OPTS." >&2
            return 1
        fi
        local parsed=()
        mapfile -d '' -t parsed < <(
            python3 - "${SSH_EXTRA_OPTS}" << 'PYEOF'
import shlex
import sys
for tok in shlex.split(sys.argv[1]):
    sys.stdout.buffer.write(tok.encode("utf-8") + b"\0")
PYEOF
        )
        opts+=("${parsed[@]}")
    else
        opts+=(-o "StrictHostKeyChecking=yes")
    fi
    if [[ -n "${key_file}" && -f "${key_file}" ]]; then
        opts+=(-i "${key_file}" -o "IdentitiesOnly=yes")
    fi
    printf '%s\n' "${opts[@]}"
}

readonly LIVE_FALLBACK_PORT_SPAN=1000

allocate_free_local_port() {
    if command -v python3 > /dev/null 2>&1; then
        python3 - "${LOOPBACK_IPV4}" << 'PYEOF'
import socket
import sys
s = socket.socket()
s.bind((sys.argv[1], 0))
print(s.getsockname()[1])
s.close()
PYEOF
        return 0
    fi
    echo "$((EPHEMERAL_PORT_MIN + (RANDOM % LIVE_FALLBACK_PORT_SPAN)))"
}

test_local_tcp_forwarding() {
    local admin_user="$1"
    local key_file="$2"
    local free_port
    free_port="$(allocate_free_local_port)"

    local ssh_opts=()
    mapfile -t ssh_opts < <(build_live_ssh_opts "${TARGET_SSH_PORT}" "${key_file}")

    timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh -N \
        -o "ExitOnForwardFailure=yes" \
        "${ssh_opts[@]}" \
        -L "${LOOPBACK_IPV4}:${free_port}:${LOOPBACK_IPV4}:${TARGET_SSH_PORT}" \
        "${admin_user}@${SERVER_IP}" > /dev/null 2>&1 &
    ACTIVE_TUNNEL_PID=$!

    local tunnel_ok=false
    local attempt
    for ((attempt = 1; attempt <= MAX_SERVICE_WAIT_ATTEMPTS; attempt++)); do
        if ! kill -0 "${ACTIVE_TUNNEL_PID}" 2> /dev/null; then
            break
        fi
        if probe_ssh_banner "${LOOPBACK_IPV4}" "${free_port}" 1; then
            tunnel_ok=true
            break
        fi
        sleep 0.5
    done

    cleanup_tunnel
    [[ "${tunnel_ok}" == "true" ]]
}

test_reverse_tcp_forwarding() {
    local admin_user="$1"
    local key_file="$2"
    local free_port
    free_port="$(allocate_free_local_port)"

    local ssh_opts=()
    mapfile -t ssh_opts < <(build_live_ssh_opts "${TARGET_SSH_PORT}" "${key_file}")

    timeout "${SSH_COMMAND_TIMEOUT_SEC}s" ssh \
        -o "ExitOnForwardFailure=yes" \
        "${ssh_opts[@]}" \
        -R "${LOOPBACK_IPV4}:${free_port}:${LOOPBACK_IPV4}:${free_port}" \
        "${admin_user}@${SERVER_IP}" "true" > /dev/null 2>&1
}
