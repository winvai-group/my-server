#!/bin/bash
# ==============================================================================
# tests/verify_mock_helpers.sh
# Purpose: Shared mock fixture builder for tests/test_verify_checks.sh.
# ==============================================================================
# shellcheck disable=SC2317

if [[ -n "${_TESTS_VERIFY_MOCK_HELPERS_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _TESTS_VERIFY_MOCK_HELPERS_LOADED=1

create_hardened_mock_env() {
    local sandbox="$1"
    local mock_bin="${sandbox}/bin"
    local mock_admin_home="${sandbox}/admin-home"
    mkdir -p "${mock_bin}" "${sandbox}/backups/hardening-20261201-000000.001" "${mock_admin_home}/.ssh"
    echo "2026-12-01 00:00:00.001|abc|600|root:root|/etc/hosts" > "${sandbox}/backups/hardening-20261201-000000.001/manifest.log"
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGenericCiTestKeyForDryRunValidationOnly001 user@test" > "${mock_admin_home}/.ssh/authorized_keys"

    printf '#!/bin/bash\nrestic backup --exclude-caches --exclude /var/lib/restic-repo /etc\nexit 0\n' > "${sandbox}/restic-backup.sh"
    chmod +x "${sandbox}/restic-backup.sh"
    echo "test-admin ALL=(ALL) ALL" > "${sandbox}/99-hardening-admin"
    echo "umask 027" > "${sandbox}/root.bashrc"
    printf '127.0.0.1 localhost\n127.0.1.1 server.hardened.local server\n' > "${sandbox}/hosts"
    printf 'Package: iptables-persistent netfilter-persistent\nPin: release *\nPin-Priority: -1\n' > "${sandbox}/99-hardening-firewall"
    printf '[DEFAULT]\nbanaction = ufw\n' > "${sandbox}/jail.local"
    printf '2026-12-07 00:00:00 fail2ban.server [1]: INFO Starting Fail2ban\n' > "${sandbox}/fail2ban.log"

    cat << 'EOF' > "${mock_bin}/hostname"
#!/bin/bash
echo "${MOCK_HOSTNAME_FQDN:-server.hardened.local}"
EOF
    cat << 'EOF' > "${mock_bin}/ss"
#!/bin/bash
if [[ "${MOCK_SS_MODE:-no_web}" == "docker_proxy" ]]; then
  printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n' "${TARGET_SSH_PORT:-2222}"
  printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:* users:(("docker-proxy",pid=200,fd=4))\n' "${PORT_HTTP:-80}"
  printf 'LISTEN 0 4096 0.0.0.0:%s 0.0.0.0:* users:(("docker-proxy",pid=201,fd=4))\n' "${PORT_HTTPS:-443}"
else
  printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n' "${TARGET_SSH_PORT:-2222}"
fi
EOF
    cat << 'EOF' > "${mock_bin}/sshd"
#!/bin/bash
printf "permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\nport %s\nallowusers %s\nallowtcpforwarding %s\ngatewayports no\nx11forwarding no\nallowagentforwarding no\npermittunnel no\n" \
  "${TARGET_SSH_PORT:-2222}" "${TARGET_ADMIN_USER:-test-admin}" "${SSH_ALLOW_TCP_FORWARDING:-no}"
EOF
    cat << 'EOF' > "${mock_bin}/ufw"
#!/bin/bash
if [[ "${MOCK_UFW_MISSING:-false}" == "true" ]]; then exit 127; fi
cat << 'UFWEOF'
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
80/tcp                     ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
2222/tcp                   LIMIT IN    Anywhere
UFWEOF
EOF
    cat << 'EOF' > "${mock_bin}/dpkg-query"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/dig"
#!/bin/bash
if [[ "${1:-}" == "@${LOOPBACK_IPV4:-127.0.0.1}" ]]; then
    printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\nexample.com.\t300\tIN\tA\t192.0.2.1\n'
    exit 0
fi
if [[ "${1:-}" == "+tcp" && "${MOCK_TCP_DNS_LEAK:-false}" == "true" ]]; then
    printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\nexample.com.\t300\tIN\tA\t192.0.2.1\n'
    exit 0
fi
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/sysctl"
#!/bin/bash
case "${2:-}" in
  net.ipv4.tcp_syncookies|kernel.dmesg_restrict|kernel.unprivileged_bpf_disabled) echo "1" ;;
  kernel.kptr_restrict|kernel.yama.ptrace_scope|fs.protected_fifos|fs.protected_regular) echo "2" ;;
  fs.suid_dumpable) echo "${MOCK_SUID_DUMPABLE:-0}" ;;
  net.ipv4.tcp_congestion_control) echo "bbr" ;;
  *) echo "0" ;;
esac
EOF
    cat << 'EOF' > "${mock_bin}/aa-status"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/mount"
#!/bin/bash
echo "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,noexec,relatime)"
EOF
    cat << 'EOF' > "${mock_bin}/nginx"
#!/bin/bash
exit 1
EOF
    cat << 'EOF' > "${mock_bin}/systemctl"
#!/bin/bash
if [[ "${1:-}" == "is-active" && "${3:-}" == "nginx" ]]; then exit 3; fi
if [[ "${1:-}" == "is-active" && "${3:-}" == "apport.service" ]]; then
  if [[ "${MOCK_APPORT_ACTIVE:-false}" == "true" ]]; then exit 0; fi
  exit 3
fi
if [[ "${1:-}" == "is-enabled" && "${2:-}" == "apport.service" ]]; then
  echo "masked"
  exit 0
fi
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/fail2ban-client"
#!/bin/bash
case "${1:-} ${2:-}" in
  "status sshd") exit 0 ;;
  "status nginx-http-auth"|"status nginx-botsearch")
    if [[ "${MOCK_NGINX_JAILS_ACTIVE:-false}" == "true" ]]; then exit 0; fi
    exit 1
    ;;
  *) exit 0 ;;
esac
EOF
    cat << 'EOF' > "${mock_bin}/journalctl"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/auditctl"
#!/bin/bash
echo "-w /etc/passwd -p wa -k identity"
EOF
    cat << 'EOF' > "${mock_bin}/id"
#!/bin/bash
exit 0
EOF
    cat << 'EOF' > "${mock_bin}/ssh-keygen"
#!/bin/bash
echo "256 SHA256:mock user@test (ED25519)"
EOF
    cat << 'EOF' > "${mock_bin}/lynis"
#!/bin/bash
echo "  Hardening index : 80 [################    ]"
EOF
    chmod +x "${mock_bin}"/*
}

run_mocked_suite() {
    local sandbox="$1"
    local repo_root="$2"
    local extra_path="${sandbox}/bin"
    if [[ -n "${MOCK_SKIP_UFW_PATH:-}" ]]; then
        extra_path="${sandbox}/bin_no_ufw"
        mkdir -p "${extra_path}"
        cp -a "${sandbox}/bin/." "${extra_path}/"
        rm -f "${extra_path}/ufw"
    fi

    PATH="${extra_path}:/usr/bin:/bin" \
        BACKUP_BASE_DIR="${sandbox}/backups" \
        RESTIC_BACKUP_SCRIPT="${sandbox}/restic-backup.sh" \
        SUDOERS_DROPIN_FILE="${sandbox}/99-hardening-admin" \
        ROOT_BASHRC_FILE="${sandbox}/root.bashrc" \
        HOSTS_FILE="${sandbox}/hosts" \
        APT_UFW_PIN_FILE="${sandbox}/99-hardening-firewall" \
        FAIL2BAN_JAIL_LOCAL="${sandbox}/jail.local" \
        FAIL2BAN_LOG_FILE="${sandbox}/fail2ban.log" \
        TARGET_SSH_PORT=2222 \
        TARGET_ADMIN_USER="test-admin" \
        TARGET_HOSTNAME="server.hardened.local" \
        TEST_EXTERNAL_DNS_IP="${DEFAULT_TEST_EXTERNAL_DNS_IP}" \
        ALLOW_PASSWORDLESS_SUDO="false" \
        SSH_ALLOW_TCP_FORWARDING="no" \
        bash -c "
            source '${repo_root}/lib/verify.sh'
            get_user_home() { echo '${sandbox}/admin-home'; }
            is_container_env() { return 1; }
            run_verification_suite
        "
}
