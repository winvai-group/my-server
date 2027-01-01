#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/constants.sh
# Purpose: Protocol, system, and baseline constants (Zero Magic Numbers Policy).
# ==============================================================================
# shellcheck disable=SC2034,SC2317

# Include guard to allow safe multiple sourcing
if [[ -n "${_LINUX_HARDENING_CONSTANTS_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_CONSTANTS_LOADED=1

# Network Port Constants
readonly PORT_HTTP=80
readonly PORT_HTTPS=443
readonly PORT_SSH_DEFAULT=22
readonly PORT_DNS_PLAINTEXT=53
readonly PORT_DOH_STANDARD=443
readonly PORT_DNS_PROXY_DEFAULT=5353
readonly DNSCRYPT_UPSTREAM_VERSION="2.1.22"
readonly DNSCRYPT_SHA256_X86_64="240242ade9fcaf4370f4fc4f8da4596bbd7ce07f88e586722aa01d2c627c6e96"
readonly DNSCRYPT_SHA256_ARM64="771b7dfe2c3123866428a1ff0a72d927459c60f1512baeb224d8662c9df3bead"
readonly DNSCRYPT_SHA256_ARM="f6f8646174eece18439ebb1929e431b46d8424ba26eaf44a32685841c06703ad"
readonly DNSCRYPT_SHA256_I386="bbf7b30a818699c4d03c1699912e45f7b26649b3f0a4e8ff77012f88da488f89"
readonly PORT_NGINX_BACKEND_DEFAULT=8080

# Port Range Boundaries
readonly MIN_VALID_PORT=1
readonly MAX_VALID_PORT=65535
readonly EPHEMERAL_PORT_MIN=32768
readonly EPHEMERAL_PORT_MAX=60999

# OpenSSH Baseline Security Constants
readonly DEFAULT_SSH_ALLOW_TCP_FORWARDING="no"
readonly SSH_LOG_LEVEL="VERBOSE"
readonly SSH_KEX_ALGORITHMS="sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
readonly SSH_CIPHERS="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
readonly SSH_MACS="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
readonly SSH_MAX_AUTH_TRIES=3
readonly SSH_MAX_SESSIONS=2
readonly SSH_LOGIN_GRACE_TIME=30
readonly SSH_CLIENT_ALIVE_INTERVAL=300
readonly SSH_CLIENT_ALIVE_COUNT_MAX=2

# Filesystem Permission Modes (Octal Strings)
readonly PERM_SSH_DIR="700"
readonly PERM_AUTH_KEYS="600"
readonly PERM_CONFIG_DIR="755"
readonly PERM_WEBROOT_DIR="755"
readonly PERM_SECURE_CONFIG="600"
readonly PERM_PUBLIC_CONFIG="644"
readonly PERM_BACKUP_DIR="700"
readonly PERM_OWNER_EXEC="700"
readonly PERM_EXEC_SCRIPT="750"
readonly PERM_SUDOERS_FILE="440"
readonly PERM_SWAP_FILE="600"

# Timeouts & Retry Limits (in seconds unless stated)
readonly DIG_TIMEOUT_SEC=5
readonly CONNECT_TIMEOUT_SEC=7
readonly SSH_COMMAND_TIMEOUT_SEC=15
readonly SSH_CLIENT_KEEPALIVE_INTERVAL_SEC=30
readonly SSH_CLIENT_KEEPALIVE_COUNT_MAX=20
readonly SSH_CONTROL_PERSIST_SEC="300s"
readonly SSH_RETRY_DELAY_SEC=2
readonly SSH_BANNER_PROBE_TIMEOUT_SEC=3
readonly REMOTE_PREREQ_TIMEOUT_SEC=180

# User ID (UID) Boundaries
readonly UID_MIN_NON_ROOT=1000
readonly UID_NOBODY=65534
readonly DEPLOY_UPLOAD_TIMEOUT_SEC=60
readonly DEPLOY_EXECUTION_TIMEOUT_SEC=1200
readonly APT_TIMEOUT_SEC=900
readonly APT_LOCK_TIMEOUT_SEC=60
readonly APT_LOCK_GRACE_TIMEOUT_SEC=60
readonly CLOUD_INIT_TIMEOUT_SEC=120
readonly SERVICE_TIMEOUT_SEC=15
readonly LYNIS_TIMEOUT_SEC=180
readonly SLEEP_STEP_SEC=1
readonly MAX_SERVICE_WAIT_ATTEMPTS=10

# System Resource Thresholds & Memory Safeguards
readonly MEM_LOW_THRESHOLD_MB=3072
readonly SWAP_MIN_THRESHOLD_MB=512
readonly SWAP_AUTO_SIZE_MB=2048

# Firewall & Brute-Force Rate Limits
readonly DEFAULT_UFW_MODE="reconcile"
readonly DEFAULT_UFW_ALLOW_DESTRUCTIVE_RESET="false"
readonly UFW_MANAGED_COMMENT_PREFIX="lhs:"
readonly DEFAULT_PROTECT_UFW_APT_PIN="true"
readonly DEFAULT_FAIL2BAN_BANACTION="ufw"
readonly DEFAULT_FAIL2BAN_ENABLE_NGINX_JAILS="auto"
readonly FW_SSH_RATE_LIMIT="6/minute"
readonly SSH_RATE_LIMIT_COOLDOWN_SEC=32
readonly FAIL2BAN_BANTIME=3600
readonly FAIL2BAN_FINDTIME=600
readonly FAIL2BAN_MAXRETRY=5

# Nginx Hardening Defaults (Slowloris/DoS timeouts, connection draining & worker isolation)
readonly DEFAULT_ENABLE_HOST_NGINX="true"
readonly NGINX_WORKER_CONNECTIONS=4096
readonly NGINX_RATE_LIMIT_ZONE_SIZE="10m"
readonly NGINX_RATE_LIMIT_GENERAL_RATE="20r/s"
readonly NGINX_BURST_GENERAL=50
readonly NGINX_CONN_PER_IP=20
readonly NGINX_SSL_CACHE_SIZE="10m"
readonly NGINX_HSTS_MAX_AGE=63072000
readonly DEFAULT_NGINX_HSTS_INCLUDE_SUBDOMAINS="false"
readonly DEFAULT_NGINX_HSTS_PRELOAD="false"
readonly DEFAULT_ENABLE_ACME_CERTBOT="false"
readonly DEFAULT_SSL_CERT_PATH="/etc/ssl/certs/hardening-selfsigned.crt"
readonly DEFAULT_SSL_KEY_PATH="/etc/ssl/private/hardening-selfsigned.key"
readonly NGINX_CLIENT_BODY_TIMEOUT=10
readonly NGINX_CLIENT_HEADER_TIMEOUT=10
readonly NGINX_SEND_TIMEOUT=10
readonly NGINX_RESOLVER_TIMEOUT=5
readonly NGINX_STREAM_TIMEOUT=5
readonly SSL_SELFSIGNED_DAYS=365
readonly SSL_SELFSIGNED_KEYSPEC="rsa:2048"

# Kernel sysctl Values (Integers)
readonly SYSCTL_ENABLE=1
readonly SYSCTL_DISABLE=0
readonly RP_FILTER_STRICT=1
readonly RP_FILTER_LOOSE=2
readonly KPTR_RESTRICT_MAX=2
readonly DMESG_RESTRICT_ON=1
readonly PTRACE_SCOPE_RESTRICTED=2
readonly BPF_DISABLE_UNPRIV=1
readonly SUID_DUMPABLE_DISABLE=0
readonly PROTECTED_FIFOS_STRICT=2
readonly PROTECTED_REGULAR_STRICT=2

# Logging & Retention Defaults
readonly DEFAULT_JOURNALD_MAX_USE="500M"
readonly DEFAULT_BACKUP_RETENTION_DAYS=30

# System Addresses and Defaults
readonly LOOPBACK_IPV4="127.0.0.1"
readonly LOOPBACK_IPV6="::1"
readonly SYSTEMD_RESOLVED_STUB="127.0.0.53"
readonly DEFAULT_DNS_MODE="doh-global"
readonly DEFAULT_DOH_PRESERVE_RESOLV="false"
readonly DEFAULT_TEST_EXTERNAL_DNS_IP="8.8.8.8"
readonly DEFAULT_BOOTSTRAP_RESOLVERS="9.9.9.9:53,1.1.1.1:53"
readonly DEFAULT_ADMIN_USER="secadmin"
readonly DEFAULT_ALLOW_ADMIN_USER_FALLBACK="false"
readonly DEFAULT_ALLOW_PASSWORDLESS_SUDO="false"
readonly DEFAULT_RESTIC_REPOSITORY="/var/lib/restic-repo"
readonly DEFAULT_LOG_FILE="/var/log/server-hardening.log"
readonly DEFAULT_BACKUP_BASE_DIR="/var/backups"

# Exit Status Codes
readonly EXIT_SUCCESS=0
readonly EXIT_ERR_ARGS=1
readonly EXIT_ERR_CONFIG=2
readonly EXIT_ERR_PRIVILEGE=3
readonly EXIT_ERR_OS=4
readonly EXIT_ERR_NETWORK=5
readonly EXIT_ERR_SECURITY=6
readonly EXIT_ERR_EXEC=7
readonly EXIT_ERR_ROLLBACK=8
