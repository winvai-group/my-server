#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_deploy_repeat_run.sh
# Purpose: Unit tests for zero-edit repeat-run detection, candidate admin user
#          resolution, key auth fallback, and privilege escalation in deploy_ssh.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# shellcheck source=lib/constants.sh
source "${REPO_ROOT}/lib/constants.sh"
# shellcheck source=lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=lib/deploy_ssh.sh
source "${REPO_ROOT}/lib/deploy_ssh.sh"
# shellcheck source=lib/deploy_profile.sh
source "${REPO_ROOT}/lib/deploy_profile.sh"

reset_mock_env() {
    SERVER_IP="203.0.113.10"
    SSH_PORT=22
    INITIAL_SSH_PORT=22
    TARGET_SSH_PORT=2222
    SSH_USER=""
    INITIAL_USER="ubuntu"
    TARGET_ADMIN_USER="secadmin"
    INITIAL_AUTH_METHOD="password"
    INITIAL_SSH_KEY_PATH=""
    TARGET_ADMIN_SSH_PUBKEY_FILE=""
    INITIAL_PASSWORD=""
    SUDO_PASSWORD=""
    INITIAL_PRIVILEGE_ESCALATION="sudo_password"
    ALLOW_PASSWORDLESS_SUDO="false"
    CONNECT_PORT=""
    CONNECT_USER=""
    IS_REPEAT_RUN=false
    REPEAT_DETECTION_REASON=""
    RESOLVED_KEY_FILE=""
    ASKPASS_SCRIPT=""
    CM_SOCK="/tmp/test-cm-$$"
}

test_initial_provisioning_detection() {
    echo "=== Running Initial Provisioning Mode Detection Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    reset_mock_env
    touch "${sandbox}/id_ed25519" "${sandbox}/id_ed25519.pub"
    TARGET_ADMIN_SSH_PUBKEY_FILE="${sandbox}/id_ed25519.pub"

    probe_tcp_port() {
        local _host="$1"
        local port="$2"
        [[ "${port}" == "22" ]]
    }
    probe_ssh_key_auth() {
        return 1
    }

    detect_connection_profile > /dev/null 2>&1

    assert_equals "false" "${IS_REPEAT_RUN}" "Initial run sets IS_REPEAT_RUN=false when port 22 open and 2222 closed"
    assert_equals "22" "${CONNECT_PORT}" "Initial run keeps CONNECT_PORT=22"
    assert_equals "ubuntu" "${CONNECT_USER}" "Initial run keeps CONNECT_USER=ubuntu"
    assert_equals "password" "${INITIAL_AUTH_METHOD}" "Initial run preserves password auth"

    # Custom INITIAL_SSH_PORT=2220 with default SSH_PORT=22 should probe 2220
    reset_mock_env
    SSH_PORT=22
    INITIAL_SSH_PORT=2220
    TARGET_SSH_PORT=2222
    probe_tcp_port() {
        local _host="$1"
        local port="$2"
        [[ "${port}" == "2220" ]]
    }
    detect_connection_profile > /dev/null 2>&1
    assert_equals "false" "${IS_REPEAT_RUN}" "Custom INITIAL_SSH_PORT=2220 with default SSH_PORT=22 detects initial run"
    assert_equals "2220" "${CONNECT_PORT}" "Custom INITIAL_SSH_PORT=2220 takes precedence over default SSH_PORT=22"

    cleanup_test_sandbox "${sandbox}"
}

test_repeat_run_non_root_ubuntu() {
    echo "=== Running Repeat Run Detection (INITIAL_USER=ubuntu) Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    reset_mock_env
    touch "${sandbox}/id_ed25519" "${sandbox}/id_ed25519.pub"
    TARGET_ADMIN_SSH_PUBKEY_FILE="${sandbox}/id_ed25519.pub"
    INITIAL_USER="ubuntu"
    INITIAL_AUTH_METHOD="password"
    INITIAL_PASSWORD=""

    probe_tcp_port() {
        local _host="$1"
        local port="$2"
        [[ "${port}" == "2222" ]]
    }
    probe_ssh_key_auth() {
        local _host="$1"
        local port="$2"
        local user="$3"
        [[ "${port}" == "2222" && "${user}" == "ubuntu" ]]
    }

    detect_connection_profile > /dev/null 2>&1
    setup_auth_wrapper

    assert_equals "true" "${IS_REPEAT_RUN}" "Repeat run detected when port 22 closed and 2222 open (ubuntu)"
    assert_equals "2222" "${CONNECT_PORT}" "Repeat run switches CONNECT_PORT to 2222"
    assert_equals "ubuntu" "${CONNECT_USER}" "Repeat run resolves non-root admin user ubuntu"
    assert_equals "key" "${INITIAL_AUTH_METHOD}" "Repeat run switches INITIAL_AUTH_METHOD to 'key' for non-root ubuntu"
    assert_equals "" "${ASKPASS_SCRIPT}" "Repeat run skips password prompt / askpass creation"

    cleanup_test_sandbox "${sandbox}"
}

test_repeat_run_root_to_secadmin() {
    echo "=== Running Repeat Run Detection (INITIAL_USER=root -> secadmin) Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    reset_mock_env
    touch "${sandbox}/id_ed25519" "${sandbox}/id_ed25519.pub"
    TARGET_ADMIN_SSH_PUBKEY_FILE="${sandbox}/id_ed25519.pub"
    INITIAL_USER="root"
    TARGET_ADMIN_USER="secadmin"
    INITIAL_AUTH_METHOD="password"
    INITIAL_PRIVILEGE_ESCALATION="none"

    probe_tcp_port() {
        local _host="$1"
        local port="$2"
        [[ "${port}" == "2222" ]]
    }
    probe_ssh_key_auth() {
        local _host="$1"
        local port="$2"
        local user="$3"
        [[ "${port}" == "2222" && "${user}" == "secadmin" ]]
    }

    detect_connection_profile > /dev/null 2>&1
    setup_auth_wrapper

    assert_equals "true" "${IS_REPEAT_RUN}" "Repeat run detected when port 22 closed and 2222 open (root -> secadmin)"
    assert_equals "2222" "${CONNECT_PORT}" "Repeat run switches CONNECT_PORT to 2222 (root -> secadmin)"
    assert_equals "secadmin" "${CONNECT_USER}" "Repeat run skips root and selects TARGET_ADMIN_USER=secadmin"
    assert_equals "key" "${INITIAL_AUTH_METHOD}" "Repeat run enforces INITIAL_AUTH_METHOD='key'"

    cleanup_test_sandbox "${sandbox}"
}

test_repeat_run_explicit_ssh_port_and_fallback() {
    echo "=== Running Repeat Run SSH_PORT==TARGET_SSH_PORT & Connectivity Fallback Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    reset_mock_env
    touch "${sandbox}/custom_key"
    INITIAL_SSH_KEY_PATH="${sandbox}/custom_key"
    SSH_PORT=2222
    TARGET_SSH_PORT=2222
    INITIAL_USER="ubuntu"
    INITIAL_AUTH_METHOD="password"

    probe_tcp_port() {
        return 1
    }
    probe_ssh_key_auth() {
        local _host="$1"
        local port="$2"
        local user="$3"
        local key_file="$4"
        [[ "${port}" == "2222" && "${user}" == "ubuntu" && "${key_file}" == "${INITIAL_SSH_KEY_PATH}" ]]
    }

    detect_connection_profile > /dev/null 2>&1

    assert_equals "true" "${IS_REPEAT_RUN}" "Repeat run detected when SSH_PORT == TARGET_SSH_PORT"
    assert_equals "key" "${INITIAL_AUTH_METHOD}" "SSH_PORT == TARGET_SSH_PORT switches auth to 'key'"
    assert_equals "${INITIAL_SSH_KEY_PATH}" "${RESOLVED_KEY_FILE}" "Resolved INITIAL_SSH_KEY_PATH cleanly"

    # Test connectivity fallback when initial port 22 fails and 2222 accepts key auth
    reset_mock_env
    touch "${sandbox}/id_ed25519" "${sandbox}/id_ed25519.pub"
    TARGET_ADMIN_SSH_PUBKEY_FILE="${sandbox}/id_ed25519.pub"
    CONNECT_PORT=22
    CONNECT_USER="ubuntu"
    INITIAL_AUTH_METHOD="password"
    IS_REPEAT_RUN=false

    run_remote_ssh() {
        local cmd="$1"
        [[ "${CONNECT_PORT}" == "2222" && "${INITIAL_AUTH_METHOD}" == "key" && "${cmd}" == "uname -srm" ]]
    }
    probe_ssh_key_auth() {
        local _host="$1"
        local port="$2"
        local user="$3"
        [[ "${port}" == "2222" && "${user}" == "ubuntu" ]]
    }

    verify_remote_connectivity > /dev/null 2>&1
    assert_equals "true" "${IS_REPEAT_RUN}" "Connectivity fallback switches IS_REPEAT_RUN=true"
    assert_equals "2222" "${CONNECT_PORT}" "Connectivity fallback switches CONNECT_PORT=2222"
    assert_equals "key" "${INITIAL_AUTH_METHOD}" "Connectivity fallback switches INITIAL_AUTH_METHOD='key'"

    cleanup_test_sandbox "${sandbox}"
}

test_privilege_escalation_resolution() {
    echo "=== Running Privilege Escalation Resolution Tests ==="

    # Case 1: ALLOW_PASSWORDLESS_SUDO=true (sudo -n true passes)
    reset_mock_env
    CONNECT_USER="secadmin"
    ALLOW_PASSWORDLESS_SUDO="true"
    INITIAL_PRIVILEGE_ESCALATION="sudo_password"

    run_remote_ssh() {
        [[ "$1" == "sudo -n true" ]]
    }
    resolve_remote_privilege_escalation > /dev/null 2>&1
    assert_equals "sudo_nopasswd" "${INITIAL_PRIVILEGE_ESCALATION}" "Auto-selects sudo_nopasswd when sudo -n true succeeds"

    # Case 2: ALLOW_PASSWORDLESS_SUDO=false, SUDO_PASSWORD empty, falls back to INITIAL_PASSWORD
    reset_mock_env
    CONNECT_USER="ubuntu"
    ALLOW_PASSWORDLESS_SUDO="false"
    INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
    INITIAL_PASSWORD="mock-initial-secret"
    SUDO_PASSWORD=""

    run_remote_ssh() {
        return 1
    }
    run_remote_ssh_with_stdin() {
        local secret="$1"
        local cmd="$2"
        [[ "${secret}" == "mock-initial-secret" && "${cmd}" == "sudo -S -p '' true" ]]
    }
    resolve_remote_privilege_escalation > /dev/null 2>&1
    assert_equals "sudo_password" "${INITIAL_PRIVILEGE_ESCALATION}" "Falls back to sudo_password when sudo -n fails"
    assert_equals "mock-initial-secret" "${SUDO_PASSWORD}" "Reuses INITIAL_PASSWORD when SUDO_PASSWORD is empty"

    # Case 3: ALLOW_PASSWORDLESS_SUDO=false, both passwords empty -> prompts securely once
    reset_mock_env
    CONNECT_USER="secadmin"
    ALLOW_PASSWORDLESS_SUDO="false"
    INITIAL_PASSWORD=""
    SUDO_PASSWORD=""

    run_remote_ssh() {
        return 1
    }
    run_remote_ssh_with_stdin() {
        local secret="$1"
        local cmd="$2"
        [[ "${secret}" == "prompted-sudo-pass" && "${cmd}" == "sudo -S -p '' true" ]]
    }
    resolve_remote_privilege_escalation <<< "prompted-sudo-pass" > /dev/null 2>&1
    assert_equals "sudo_password" "${INITIAL_PRIVILEGE_ESCALATION}" "Prompts securely when sudo password is empty"
    assert_equals "prompted-sudo-pass" "${SUDO_PASSWORD}" "Captures prompted sudo password cleanly"
}

test_real_ssh_banner_probe() {
    echo "=== Running Real SSH Banner Probe Tests ==="

    if ! command -v python3 &> /dev/null; then
        echo "  [ SKIP ] python3 unavailable; skipping real socket banner probe tests"
        return 0
    fi

    local port_file=""
    port_file="$(mktemp /tmp/ssh_banner_probe_ports.XXXXXX)"
    rm -f "${port_file}"

    python3 - "${LOOPBACK_IPV4}" "${port_file}" << 'PYEOF' > /dev/null 2>&1 &
import os
import socket
import sys
import time

host, port_file = sys.argv[1], sys.argv[2]

ssh_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ssh_srv.bind((host, 0))
ssh_srv.listen(4)

proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
proxy_srv.bind((host, 0))
proxy_srv.listen(4)

closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
closed_sock.bind((host, 0))
closed_port = closed_sock.getsockname()[1]
closed_sock.close()

with open(port_file + ".tmp", "w", encoding="utf-8") as f:
    f.write(f"{ssh_srv.getsockname()[1]} {proxy_srv.getsockname()[1]} {closed_port}\n")
os.replace(port_file + ".tmp", port_file)

end_t = time.time() + 10
ssh_srv.settimeout(0.2)
proxy_srv.settimeout(0.2)
held = []
while time.time() < end_t:
    try:
        conn, _ = ssh_srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_test\r\n")
        conn.close()
    except OSError:
        pass
    try:
        pconn, _ = proxy_srv.accept()
        held.append(pconn)
    except OSError:
        pass
for p in held:
    p.close()
ssh_srv.close()
proxy_srv.close()
PYEOF
    local srv_pid=$!

    local probe_info=""
    local attempt=0
    while ((attempt < 30)); do
        if [[ -s "${port_file}" ]]; then
            probe_info="$(cat "${port_file}")"
            break
        fi
        sleep 0.1
        attempt=$((attempt + 1))
    done

    local ssh_port="" proxy_port="" closed_port=""
    if [[ -n "${probe_info}" ]]; then
        read -r ssh_port proxy_port closed_port <<< "${probe_info}"
    fi

    local rc=0
    if [[ -n "${ssh_port}" ]]; then
        probe_tcp_port "${LOOPBACK_IPV4}" "${ssh_port}" "2" || rc=$?
        assert_equals "0" "${rc}" "probe_tcp_port succeeds when real SSH- banner is received"

        rc=0
        probe_tcp_port "${LOOPBACK_IPV4}" "${proxy_port}" "1" || rc=$?
        assert_equals "1" "${rc}" "probe_tcp_port rejects silent TCP proxy without SSH- banner"

        rc=0
        probe_tcp_port "${LOOPBACK_IPV4}" "${closed_port}" "1" || rc=$?
        assert_equals "1" "${rc}" "probe_tcp_port fails cleanly on closed TCP port"
    else
        assert_equals "non-empty" "" "Local Python mock sockets started cleanly"
    fi

    kill "${srv_pid}" 2> /dev/null || true
    wait "${srv_pid}" 2> /dev/null || true
    rm -f "${port_file}" "${port_file}.tmp"
}

main() {
    test_real_ssh_banner_probe
    test_initial_provisioning_detection
    test_repeat_run_non_root_ubuntu
    test_repeat_run_root_to_secadmin
    test_repeat_run_explicit_ssh_port_and_fallback
    test_privilege_escalation_resolution

    echo ""
    echo "Deploy Repeat-Run Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    if ((TEST_FAILED > 0)); then
        exit 1
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
