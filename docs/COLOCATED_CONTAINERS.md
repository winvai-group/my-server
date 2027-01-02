# Co-Located Container / Docker Hosting Profile

[English](COLOCATED_CONTAINERS.md) | [Русский](COLOCATED_CONTAINERS_RU.md)

This guide explains how to configure `linux-hardening-setup` for servers that run **co-located containerized workloads** (such as Docker Engine and Docker Compose stacks with a containerized Nginx/Traefik/Caddy edge proxy and SSH-tunneled admin endpoints). It documents the exact operational rationale behind the four key `server.conf` parameters and how they interact with host hardening phases, `lib/verify.sh`, and `--profile <id>` matrix testing (currently `colocated-containers`; legacy alias `--colocated` is deprecated).

---

## Table of Contents

- [1. Architecture Overview](#1-architecture-overview)
- [2. Core `server.conf` Parameters & Operational Rationale](#2-core-serverconf-parameters--operational-rationale)
  - [2.1 `SSH_ALLOW_TCP_FORWARDING="local"` (`lib/phase2_ssh.sh`)](#21-ssh_allow_tcp_forwardinglocal-libphase2_sshsh)
  - [2.2 `ENABLE_IP_FORWARDING="true"` (`lib/phase4_kernel.sh`)](#22-enable_ip_forwardingtrue-libphase4_kernelsh)
  - [2.3 `ENABLE_HOST_NGINX="false"` (`lib/phase5_nginx.sh` & `lib/phase3_perimeter.sh`)](#23-enable_host_nginxfalse-libphase5_nginxsh--libphase3_perimetersh)
  - [2.4 `ALLOW_PASSWORDLESS_SUDO` vs. `TARGET_ADMIN_USER` & `TARGET_ADMIN_PASSWORD_HASH` (`lib/phase1_iam.sh`)](#24-allow_passwordless_sudo-vs-target_admin_user--target_admin_password_hash-libphase1_iamsh)
- [3. Ready-to-Use Co-Located `server.conf` Profiles](#3-ready-to-use-co-located-serverconf-profiles)
  - [3.1 Fresh `root`-Only Host with Interactive `sudo` Password](#31-fresh-root-only-host-with-interactive-sudo-password)
  - [3.2 Automated CD / Stack Re-Runs (`ALLOW_PASSWORDLESS_SUDO="true"`)](#32-automated-cd--stack-re-runs-allow_passwordless_sudotrue)
- [4. Live & VMware Verification (`--profile`)](#4-live--vmware-verification---profile)

---

## 1. Architecture Overview

In a standalone deployment, `linux-hardening-setup` assumes the host itself terminates TLS via host `nginx.service`, disables IP forwarding (`net.ipv4.ip_forward = 0`), and disables all SSH TCP forwarding (`AllowTcpForwarding no`).

When the same Ubuntu 24.04 or 26.04 LTS host also runs **co-located containerized stacks**, four host-container boundaries must be aligned while keeping CIS/NIST least-privilege guarantees intact:

1. **Loopback Admin Tunnels**: Private admin UIs and gateways bound strictly to `127.0.0.1` require client-initiated `ssh -L` port forwarding.
2. **Container Bridge Networking & `DOCKER-USER`**: Docker bridge routing and container-to-container/egress isolation depend on kernel IPv4 forwarding surviving `systemd-sysctl` reloads and reboots.
3. **Edge Proxy Port Ownership (`80`/`443`)**: A containerized edge proxy (such as an Nginx, Traefik, or Caddy container) owns ports `80` and `443`, so host `nginx.service` must stay disabled while UFW permits inbound `80/tcp` and `443/tcp`.
4. **Unattended Anti-Lockout Identity**: Provisioning and re-running hardening on newly created accounts must satisfy `ensure_sudo_anti_lockout()` before root SSH login is disabled in Phase 2.

---

## 2. Core `server.conf` Parameters & Operational Rationale

### 2.1 `SSH_ALLOW_TCP_FORWARDING="local"` (`lib/phase2_ssh.sh`)

- **Target file**: `/etc/ssh/sshd_config.d/00-hardening.conf` (rendered by `render_ssh_hardening_dropin()`).
- **Standalone default**: `"no"` (`AllowTcpForwarding no`), which blocks all TCP port forwarding including `ssh -L`.
- **Co-located requirement**: Downstream stacks that bind sensitive admin gateways strictly to loopback (`127.0.0.1`) over SSH tunnels cannot be reached externally without `ssh -L` local forwarding.
- **Why `"local"` is recommended**:
  - Permits **client-initiated local loopback forwarding (`ssh -L`)** from the authenticated administrator workstation to host loopback listeners (`127.0.0.1`).
  - Explicitly writes `GatewayPorts no` and `PermitTunnel no` in `/etc/ssh/sshd_config.d/00-hardening.conf` (alongside `X11Forwarding no` and `AllowAgentForwarding no`), ensuring reverse/exposed forwarding (`ssh -R`), external interface binding, and L2/L3 SSH tunneling remain strictly blocked.
  - Verified by `sshd -T` checks in `lib/verify_network.sh` (`allowtcpforwarding local`, `gatewayports no`, `permittunnel no`) and live external probes in `.agents/scripts/verify-live-server.sh`.

### 2.2 `ENABLE_IP_FORWARDING="true"` (`lib/phase4_kernel.sh`)

- **Target file**: `/etc/sysctl.d/99-zz-hardening.conf` (rendered from `templates/sysctl/99-hardening.conf.template` and applied via `sysctl --system`).
- **Docker requirement**: Docker bridge networking and `DOCKER-USER` perimeter isolation require `net.ipv4.ip_forward = 1` (setting `ENABLE_IP_FORWARDING="true"` also selects loose `rp_filter = 2` so routed multi-interface/bridge packets are not dropped).
- **Critical `/etc/sysctl.d/` lexicographical load-order caveat**:
  - `lib/phase4_kernel.sh` intentionally writes `/etc/sysctl.d/99-zz-hardening.conf` (so it sorts after OS defaults such as `/usr/lib/sysctl.d/99-protect-links.conf`).
  - Because `99-zz-hardening.conf` sorts lexicographically **after** third-party `/etc/sysctl.d/99-*.conf` drop-ins, leaving `ENABLE_IP_FORWARDING="false"` causes `99-zz-hardening.conf` to **overwrite `net.ipv4.ip_forward` back to `0`** on every `systemd-sysctl` reload or host reboot — silently breaking container networking.
  - Therefore, every host running Docker or co-located containers alongside `linux-hardening-setup` **must** set `ENABLE_IP_FORWARDING="true"`.

### 2.3 `ENABLE_HOST_NGINX="false"` (`lib/phase5_nginx.sh` & `lib/phase3_perimeter.sh`)

- **Standalone default**: `"true"`, which installs, hardens, and runs host `nginx.service` on ports `80` and `443` (with host-neutral port-conflict detection in `lib/phase5_nginx.sh` via `get_external_tcp_port_owner()` that skips conflicting ports if an external listener already owns them).
- **Co-located behavior (`ENABLE_HOST_NGINX="false"`)**:
  - `configure_nginx_reverse_proxy()` removes hardening vhost symlinks and invokes `disable_host_nginx_service()` (`systemctl stop/disable/reset-failed nginx`), keeping ports `80` and `443` completely free for a containerized edge proxy (such as an Nginx, Traefik, or Caddy container).
  - Phase 3 (`lib/phase3_perimeter.sh`) **still opens `80/tcp` and `443/tcp` in UFW** so external HTTPS/HTTP traffic reaches the container edge proxy.
  - Under `FAIL2BAN_ENABLE_NGINX_JAILS="auto"` (default), `resolve_fail2ban_nginx_enabled()` automatically disables `[nginx-http-auth]` and `[nginx-botsearch]` and skips creating placeholder `/var/log/nginx/{access,error}.log` files (set `FAIL2BAN_ENABLE_NGINX_JAILS="true"` only if container Nginx logs are mounted into `/var/log/nginx/`).
  - During `lib/verify.sh`, host Nginx service checks emit `WARN` instead of `FAIL`, allowing verification to finish with `0` failures both before and after container deployment.

### 2.4 `ALLOW_PASSWORDLESS_SUDO` vs. `TARGET_ADMIN_USER` & `TARGET_ADMIN_PASSWORD_HASH` (`lib/phase1_iam.sh`)

- **Anti-lockout guard (`ensure_sudo_anti_lockout()`)**:
  - In `lib/phase1_iam.sh`, `run_phase1_iam()` calls `resolve_target_admin_user "/etc/passwd"`, applies `TARGET_ADMIN_PASSWORD_HASH` (if provided), configures SSH public keys, and runs `ensure_sudo_anti_lockout "${TARGET_ADMIN_USER}" "${ALLOW_PASSWORDLESS_SUDO:-false}"` before writing `/etc/sudoers.d/99-hardening-admin`.
  - When `TARGET_ADMIN_USER` points to a newly created account (for example, `secadmin` on a fresh `root`-only VPS) and `TARGET_ADMIN_PASSWORD_HASH=""` is empty, the new user's shadow status in `passwd -S` is locked or empty (`L`, `LK`, or `NP`).
  - If `ALLOW_PASSWORDLESS_SUDO="false"`, `ensure_sudo_anti_lockout()` **intentionally aborts deployment** via `log_fatal` — because Phase 2 sets `PermitRootLogin no`, leaving the administrator with no `root` SSH login and no usable `sudo` password (a permanent administrative lockout).
- **Valid patterns for unattended/automated re-runs and co-located stack automation**:
  1. **SSH key + passwordless `sudo` (`ALLOW_PASSWORDLESS_SUDO="true"`)**: Configure `TARGET_ADMIN_SSH_PUBKEY` or `TARGET_ADMIN_SSH_PUBKEY_FILE` (password SSH authentication remains strictly disabled via `PasswordAuthentication no`), and set `ALLOW_PASSWORDLESS_SUDO="true"`. Suitable when unattended CD pipelines or downstream provisioning stacks require non-interactive `sudo -n`.
  2. **Password-protected `sudo` (`ALLOW_PASSWORDLESS_SUDO="false"`)**:
     - On a fresh `root`-only server, supply a pre-computed SHA-512/yescrypt hash wrapped in single quotes in `TARGET_ADMIN_PASSWORD_HASH` (generated via `openssl passwd -6`, e.g., `'$6$...'` or `'$y$...'`), or
     - Reuse an existing non-root sudo-enabled `INITIAL_USER` (e.g., `ubuntu`) that already has a valid password — `resolve_target_admin_user()` automatically preserves that existing non-root user.

---

## 3. Ready-to-Use Co-Located `server.conf` Profiles

Copy `config/server.conf.example` to `config/server.conf` (`chmod 600 config/server.conf`) and adjust the parameters below for your target server.

### 3.1 Fresh `root`-Only Host with Interactive `sudo` Password

```bash
EXECUTION_MODE="remote"
SERVER_IP="203.0.113.10"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="root"
INITIAL_AUTH_METHOD="password"
INITIAL_SSH_KEY_PATH=""
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="none"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="false"
TARGET_ADMIN_PASSWORD_HASH='$6$REPLACE_WITH_SALT$REPLACE_WITH_OPENSSL_PASSWD_6_HASH'
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="local"
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"
ENABLE_IP_FORWARDING="true"
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
PROTECT_UFW_APT_PIN="true"
```

### 3.2 Automated CD / Stack Re-Runs (`ALLOW_PASSWORDLESS_SUDO="true"`)

Use either a fresh `root`-only server (`INITIAL_USER="root"`, `INITIAL_PRIVILEGE_ESCALATION="none"`) or an existing sudo cloud user (`INITIAL_USER="ubuntu"`, `INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"`):

```bash
EXECUTION_MODE="remote"
SERVER_IP="198.51.100.25"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="ubuntu"
INITIAL_AUTH_METHOD="key"
INITIAL_SSH_KEY_PATH="${HOME}/.ssh/id_ed25519"
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="true"
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="local"
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"
ENABLE_IP_FORWARDING="true"
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
PROTECT_UFW_APT_PIN="true"
```

> [!NOTE]
> `StrictHostKeyChecking=yes` is the recommended production default matching `config/server.conf.example`. Operators may temporarily adjust this option during first-time host trust if desired.

> [!TIP]
> You do **not** need to edit `server.conf` between initial provisioning and repeat CD runs: `deploy.sh` (`detect_connection_profile()`) automatically detects hardened repeat runs on `TARGET_SSH_PORT` with key auth and selects `TARGET_ADMIN_USER` / `INITIAL_USER`.

---

## 4. Live & VMware Verification (`--profile`)

1. **Sequential VMware Matrix (`--profile colocated-containers`; `--colocated` is deprecated)**:
   `.agents/scripts/run-vmware-matrix.sh --profile colocated-containers` (note: `--colocated` is kept as a deprecated alias with a warning) automatically injects:
   - `ENABLE_HOST_NGINX=false`
   - `SSH_ALLOW_TCP_FORWARDING=local`
   - `ENABLE_IP_FORWARDING=true`

   Run across Ubuntu 24.04 & 26.04 LTS clones with reboot persistence and external live probes:
   ```bash
   .agents/scripts/run-vmware-matrix.sh --snapshot-revert --profile colocated-containers --verify-reboot --verify-live
   ```

2. **Non-Destructive Operator Live Verification**:
   ```bash
   make verify-live CD_CONFIG=config/server.conf
   ```
   `.agents/scripts/verify-live-server.sh` confirms:
   - Legacy port `22` is closed and `TARGET_SSH_PORT` serves an `SSH-` banner.
   - `root` login is rejected and key authentication as the resolved admin user succeeds.
   - When `SSH_ALLOW_TCP_FORWARDING="local"`, `ssh -L` loopback forwarding **succeeds** while reverse forwarding (`ssh -R`) is **rejected**.
   - On-host `./deploy.sh --config config/server.conf --verify` reports `0` failures (`nginx.service` disabled as configured, `ip_forward = 1`, `GatewayPorts no`, `PermitTunnel no`, UFW `80/tcp` and `443/tcp` open).
