# Master Engineering Specification: linux-hardening-setup

Extracted and indexed from `D:\my-dev-drive\docs\prompts\server.md` for fast, offline agent reference.

## 1. Operating System Targets & Support Matrix
- **Ubuntu LTS Family (Exclusive Active Targets)**:
  - Ubuntu 24.04 LTS (`ubuntu-24.04`)
  - Ubuntu 26.04 LTS (`ubuntu-26.04`)
  - Key Nuances: Systemd OpenSSH socket activation (`ssh.socket`), `journald` backend for Fail2ban (`python3-systemd`), `ufw` on `nftables`, `AppArmor`, `systemd-timesyncd` or `chrony`, `apt-daily` / `unattended-upgrades` lock contention handling.

## 2. Hardening Architecture & Invariants
- **Universal External Configuration**:
  - All configurable parameters passed exclusively via `config/server.conf`.
  - Zero hardcoded environment-specific literals (IPs, domains, users, ports, tokens).
  - Protocol baseline constants declared in `lib/constants.sh`.
- **Atomic Backup Requirement**:
  - Centralized `backup_config_file "<target_path>"` invoked before modifying any system config.
  - Stored under `/var/backups/hardening-<YYYYMMDD-HHMMSS>/` with `manifest.log`.
  - Full rollback supported via `--rollback <backup_dir>`.
- **Six Phased Pipeline**:
  - **Phase 1: Base Initialization & IAM**: Package upgrade, unattended upgrades, admin user creation (`TARGET_ADMIN_USER`), Ed25519 key, UTC timezone NTP, FQDN hostname.
  - **Phase 2: OpenSSH Hardening**: Custom port `TARGET_SSH_PORT`, default port 22 disabled, root login disabled, password auth disabled, strict crypto, `sshd -t` validation before restart.
  - **Phase 3: Network Perimeter**: Strict 3-port inbound policy (HTTP 80, HTTPS 443, Custom SSH `TARGET_SSH_PORT`). Rate limiting and Fail2ban integration.
  - **Phase 4: Kernel Hardening**: `sysctl` security tunables (`tcp_syncookies`, disable ICMP redirects, `kptr_restrict`, `bbr` congestion control, `rp_filter`).
  - **Phase 5: Outgoing DoH DNS & Nginx Reverse Proxy**: Local DoH proxy (`dnscrypt-proxy`), block WAN plaintext port 53 egress, modern TLS 1.2/1.3 reverse proxy with security headers.
  - **Phase 6: Auditing & Backup Readiness**: `auditd` monitoring `/etc/passwd`, `/etc/shadow`, etc., `journald` size capping, `restic` backup scripts and timers.
