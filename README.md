# linux-hardening-setup

Production-grade, modular, and idempotent Bash automation suite for provisioning and hardening Linux servers hosting web services, reverse proxies, and VPN workloads. Adheres strictly to **CIS Linux Benchmarks**, **NIST SP 800-123**, and official operating system documentation.

---

## 1. Operating System Compatibility Matrix

| Distribution Family | Supported Versions | Init / Service Manager | Firewall Engine | Mandatory Access Control | SSH Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 22.04 LTS | systemd 249 | UFW (nftables) | AppArmor | `ssh.service` |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `ssh.socket` (Socket Activation) |
| **Debian** | 12 (Bookworm), 13 (Trixie) | systemd 252+ | UFW (nftables) | AppArmor | `ssh.service` |
| **RHEL / Rocky / AlmaLinux** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf) |
| **CentOS Stream** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf) |
| **Fedora** | 41+ | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf5) |

---

## 2. Architecture & Modular Layout

```
linux-hardening-setup/
├── deploy.sh                     # Remote provisioning wrapper (from admin workstation)
├── setup.sh                      # Main orchestrator (for local server execution)
├── config/
│   ├── server.conf.example       # Fully commented universal configuration template
│   └── server.conf               # Active configuration (git-ignored)
├── lib/
│   ├── constants.sh              # Named constants & protocols (Zero Magic Numbers)
│   ├── common.sh                 # Shared helpers, atomic backup, rollback, config validator
│   ├── detect_os.sh              # OS auto-detection & distro nuance handlers
│   ├── phase1_iam.sh             # Phase 1: Base updates, IAM, SSH key, NTP, timezone, hostname
│   ├── phase2_ssh.sh             # Phase 2: OpenSSH hardening, drop-ins, socket activation, SELinux
│   ├── phase3_perimeter.sh       # Phase 3: Strict 3-port firewall (80, 443, custom SSH), Fail2ban
│   ├── phase4_kernel.sh          # Phase 4: Kernel sysctl parameters, BBR, anti-spoofing, rp_filter
│   ├── phase5_doh_nginx.sh       # Phase 5: Outgoing DoH (dnscrypt-proxy), port 53 block, Nginx reverse proxy
│   ├── phase6_audit.sh           # Phase 6: auditd rules, journald limits, Lynis, Restic backup
│   └── verify.sh                 # Comprehensive post-install verification test suite
└── templates/                    # Production templates for Nginx, Fail2ban, sysctl, auditd, restic
```

---

## 3. Quick Start & Execution Scenarios

### Step 1: Prepare Configuration
Copy the universal template and customize your parameters:
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
nano config/server.conf
```

### Scenario A: Remote Deployment (`deploy.sh`)
Execute from an operator workstation targeting a remote VPS or VMware machine:

1. **Non-Root User with Sudo Password (e.g., Ubuntu/Debian default):**
   ```bash
   ./deploy.sh --config config/server.conf
   ```
2. **Root User with SSH Key:**
   Configure `INITIAL_USER="root"` and `INITIAL_AUTH_METHOD="key"` in `config/server.conf`, then run:
   ```bash
   ./deploy.sh --config config/server.conf
   ```
3. **Dry-Run Validation:**
   ```bash
   ./deploy.sh --config config/server.conf --dry-run
   ```

### Scenario B: Local Server Execution (`setup.sh`)
Execute directly on the target machine with root privileges:

```bash
# Full automated provisioning and hardening
sudo ./setup.sh --config config/server.conf

# Dry run simulation (no system modifications)
sudo ./setup.sh --dry-run

# Run automated verification suite only
sudo ./setup.sh --verify

# Execute a single phase (e.g. Phase 2 SSH only)
sudo ./setup.sh --phase 2
```

---

## 4. Atomic Backup & Rollback Subsystem

Every modification to system files (`/etc/ssh/`, `/etc/nginx/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/hosts`, `/etc/fstab`, etc.) automatically generates an atomic backup snapshot before changes occur.

- Backups are stored in: `/var/backups/hardening-<YYYYMMDD-HHMMSS>/`
- Full file hierarchy, permissions, and ownership are preserved with `cp -a --parents`.
- Each run maintains an audit trail in `manifest.log`.

### Performing a Rollback:
To restore all files modified during a specific hardening run:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS
```

---

## 5. Automated Verification Suite (`lib/verify.sh`)

Post-hardening compliance is automatically validated against 10 critical security checks:
1. **Listening Ports**: Confirms `PORT_SSH_DEFAULT` (22) is closed and only HTTP (80), HTTPS (443), and `TARGET_SSH_PORT` are active.
2. **OpenSSH Configuration**: Verifies effective `sshd -T` flags (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`).
3. **Host Firewall**: Verifies UFW / firewalld active enforcement with default incoming deny.
4. **Outgoing DoH & Egress Block**: Verifies that local DoH (`dig @127.0.0.1 example.com`) succeeds while external plaintext queries (`dig @8.8.8.8 example.com`) are dropped on WAN.
5. **Kernel Parameters**: Confirms `tcp_syncookies`, `kptr_restrict`, `bbr`, and `rp_filter`.
6. **MAC Security**: Confirms AppArmor or SELinux (Enforcing) status.
7. **Nginx Reverse Proxy**: Validates `nginx -t` syntax and systemd service status.
8. **Fail2ban**: Validates jail status with `backend = systemd`.
9. **Audit Subsystem**: Validates `auditctl` rules for identity and configuration tracking.
10. **Backup Integrity**: Confirms snapshot and manifest validity.

---

## 6. Operator Post-Install Checklist

- [ ] Verify SSH access on custom port: `ssh -p <TARGET_SSH_PORT> -i <KEY> <TARGET_ADMIN_USER>@<SERVER_IP>`
- [ ] Install production ACME/Certbot certificate for `PRIMARY_DOMAIN`:
  ```bash
  certbot --nginx -d app.example.com
  ```
- [ ] Configure Restic repository encryption key in `/etc/restic/restic.env` (`RESTIC_PASSWORD=...`)
- [ ] Launch internal backend application on `127.0.0.1:8080` (or enable `/etc/systemd/system/backend-sample.service.example`).

---

## 7. Verified Test Matrix (Real VMware Targets)

| Target Hostname | Target OS | Kernel | SSH Mechanism | Nginx Version | Verification Score |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `test-u2204ser64b` | Ubuntu 22.04.5 LTS | 5.15.0-203-generic | `ssh.service` | 1.18.0 (Fallback Catch-all) | **23/23 Passed (100%)** |
| `test-u2404ser64b` | Ubuntu 24.04.5 LTS | 6.8.0-90-generic | `ssh.socket` (Socket Activation) | 1.24.0 (`ssl_reject_handshake`) | **23/23 Passed (100%)** |
| `test-u2604ser64b` | Ubuntu 26.04.1 LTS | 7.0.0-9-generic | `ssh.socket` (Socket Activation) | 1.28.3 (`ssl_reject_handshake`) | **23/23 Passed (100%)** |
