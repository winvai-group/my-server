# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Production-grade, modular, and idempotent Bash automation suite for provisioning and hardening Linux servers hosting web services, reverse proxies, and VPN workloads. Adheres strictly to **CIS Linux Benchmarks**, **NIST SP 800-123**, and official operating system documentation.

---

## 1. Operating System Compatibility & Test Matrix

The project is engineered and actively testable across the following distributions:

| Distribution Family | Supported Versions | Init / Service Manager | Firewall Engine | Mandatory Access Control | Package Manager |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 22.04 LTS | systemd 249 | UFW (nftables) | AppArmor | `apt` |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `apt` (socket-activated OpenSSH) |
| **Debian** | 11 (Bullseye), 12 (Bookworm), 13 (Trixie) | systemd 247+ | UFW (nftables) | AppArmor | `apt` (journald backend for Fail2ban) |
| **AlmaLinux / RHEL** | 9, 10.2 | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf` / `dnf5` |
| **CentOS Stream** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf` |
| **Fedora** | 41, 45+ | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf5` |

> [!IMPORTANT]
> **Main Branch Gatekeeper Invariant**: Updating or merging into the `main` branch is strictly gated. All 10 designated testable targets (`ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `debian-11`, `debian-12`, `debian-13`, `almalinux-9`, `almalinux-10.2`, `centos-9-stream`, `fedora-45`) must pass verification on the active commit.

---

## 2. Architecture & Modular Layout

```
linux-hardening-setup/
├── deploy.sh                     # Remote provisioning orchestrator (from operator workstation)
├── setup.sh                      # Main orchestrator (for local server execution)
├── config/
│   ├── server.conf.example       # Fully commented universal configuration template
│   └── server.conf               # Active configuration (git-ignored)
├── lib/
│   ├── constants.sh              # Named constants & protocols (Zero Magic Numbers)
│   ├── common.sh                 # Shared helpers, atomic backup, rollback, config validator, swap & apt lock wait
│   ├── detect_os.sh              # OS auto-detection & distro nuance handlers
│   ├── phase1_iam.sh             # Phase 1: Base updates, auto-swap, cloud-init sync, IAM, SSH key, NTP, timezone, hostname
│   ├── phase2_ssh.sh             # Phase 2: OpenSSH hardening, drop-ins, socket activation, SELinux
│   ├── phase3_perimeter.sh       # Phase 3: Strict 3-port firewall (80, 443, custom SSH), Fail2ban
│   ├── phase4_kernel.sh          # Phase 4: Kernel sysctl parameters, BBR, anti-spoofing, rp_filter
│   ├── phase5_doh_nginx.sh       # Phase 5: Outgoing DoH (dnscrypt-proxy), port 53 block, Nginx reverse proxy
│   ├── phase6_audit.sh           # Phase 6: auditd rules, journald limits, Lynis, Restic backup
│   └── verify.sh                 # Comprehensive post-install verification test suite
├── .agents/                      # Autonomous agent operational directory & quality gates
│   ├── AGENTS.md                 # Agent operational mandates
│   ├── hooks.json                # Lifecycle hooks (SessionStart, PreToolUse)
│   ├── rules/                    # Enforced rules (Gatekeeper, GitHub, Doc Sync, Zero Magic Numbers)
│   ├── skills/                   # Agent operational runbooks (Matrix Test, Release, Doc Sync)
│   ├── scripts/                  # Automated quality linters and test harnesses
│   └── knowledge/                # Distro quirks database & test matrix state
├── .github/                      # GitHub production workflows, templates & standards
└── templates/                    # Production templates for Nginx, Fail2ban, sysctl, auditd, restic
```

---

## 3. Configuration Management & Zero Magic Numbers

All operational parameters are declared exclusively in `config/server.conf`. The codebase adheres strictly to the **Zero Magic Numbers** invariant:
- All protocol defaults and system baselines are defined in `lib/constants.sh` (`readonly PORT_HTTP=80`, `readonly PORT_HTTPS=443`, `readonly PORT_SSH_DEFAULT=22`, `readonly PORT_DNS_PLAINTEXT=53`).
- Dynamic operational parameters are loaded exclusively from `config/server.conf`:
  - `SERVER_IP`: Target host address or FQDN.
  - `SSH_PORT`: Connection SSH port for repeat runs.
  - `INITIAL_USER`: Initial access username (`root`, `ubuntu`, `debian`, etc.).
  - `INITIAL_AUTH_METHOD`: Authentication type (`key`, `password`, `key_with_passphrase`).
  - `TARGET_ADMIN_USER`: Dedicated non-root administrator account (default: `secadmin`). Created only when only root exists; otherwise the existing username is preserved, and administrative privilege settings (passwordless sudo, authorized SSH keys, AllowUsers) and root restrictions (`PermitRootLogin no`) are applied. Both remote deployment (`deploy.sh`) and local setup (`setup.sh`) strictly enforce this resolution.
  - `TARGET_SSH_PORT`: Hardened SSH listening port (e.g., 2222).
  - `PRIMARY_DOMAIN`: Primary domain served by Nginx HTTPS.
  - `NGINX_BACKEND_HOST`: Internal backend reverse proxy address (default: `127.0.0.1`).
  - `NGINX_BACKEND_PORT`: Internal application port (e.g., `8080`).
  - `DOH_UPSTREAM_SERVERS`: Verified DoH resolver stamps for Quad9/Cloudflare.
  - `DOH_BOOTSTRAP_RESOLVERS`: Static IP resolvers for initial DoH bootstrap.
  - `JOURNALD_MAX_USE`: Systemd journal disk cap (e.g., `500M`).

---

## 4. Quick Start & Execution Scenarios

### Step 1: Prepare Configuration
Copy the universal template and customize parameters:
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
nano config/server.conf
```

### Scenario A: Remote Deployment (`deploy.sh`)
Execute from an operator workstation targeting a remote server:

```bash
# Standard remote deployment
./deploy.sh --config config/server.conf

# Local execution mode via deploy.sh
./deploy.sh --config config/server.conf --local

# Dry run simulation (no remote execution)
./deploy.sh --config config/server.conf --dry-run

# Run automated verification suite remotely
./deploy.sh --config config/server.conf --verify

# Execute single phase remotely (e.g. Phase 2 SSH only)
./deploy.sh --config config/server.conf --phase 2

# Restore remote server from atomic backup
./deploy.sh --config config/server.conf --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN

# Show command help
./deploy.sh --help
```

### Scenario B: Local Server Execution (`setup.sh`)
Execute directly on the target machine with root privileges:

```bash
# Full automated provisioning and hardening
sudo ./setup.sh --config config/server.conf

# Dry run simulation (validates configuration and templates)
sudo ./setup.sh --dry-run

# Run automated verification suite only
sudo ./setup.sh --verify

# Execute single phase (e.g. Phase 2 SSH only)
sudo ./setup.sh --phase 2

# Restore from atomic backup
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN

# Show command help
sudo ./setup.sh --help
```

---

## 5. CLI Options Reference

| Script | Option | Description |
| :--- | :--- | :--- |
| `deploy.sh` | `--config <path>` | Path to external `server.conf` configuration file |
| `deploy.sh` | `--local` | Execute setup directly on local server without SSH transport |
| `deploy.sh` | `--dry-run` | Validate configuration without executing remote deployment |
| `deploy.sh` | `--verify` | Run automated compliance verification test suite on target server |
| `deploy.sh` | `--phase <1-6>` | Execute a single hardening phase remotely |
| `deploy.sh` | `--rollback <dir>`| Rollback changes using remote backup snapshot directory |
| `deploy.sh` | `--help` | Display usage instructions and available flags |
| `setup.sh` | `--config <path>` | Path to external `server.conf` configuration file |
| `setup.sh` | `--dry-run` | Simulate setup and template rendering without modifying system |
| `setup.sh` | `--verify` | Run automated compliance verification test suite |
| `setup.sh` | `--phase <1-6>` | Run a single hardening phase |
| `setup.sh` | `--rollback <dir>`| Restore modified configuration files from backup directory |
| `setup.sh` | `--help` | Display usage instructions and options |

> [!NOTE]
> Options `--phase`, `--verify`, and `--rollback` are mutually exclusive.

---

## 6. Atomic Backup & Rollback Subsystem

Every modification to system files (`/etc/ssh/`, `/etc/nginx/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/hosts`, `/etc/fstab`, etc.) automatically generates an atomic backup snapshot before changes occur.

- Backups are stored in: `/var/backups/hardening-<YYYYMMDD-HHMMSS.NNN>/` (timestamp includes 3-digit millisecond resolution).
- Full file hierarchy, permissions, and ownership are preserved via directory-independent atomic tree replication.
- Each run maintains an audit trail in `manifest.log` with millisecond-accurate timestamps.

### Performing a Rollback:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN
```

---

## 7. Automated Verification Suite (`lib/verify.sh`)

Post-hardening compliance is automatically validated across 12 critical security domains:
1. **Listening Ports**: Confirms `PORT_SSH_DEFAULT` (22) is closed and only HTTP (80), HTTPS (443), and `TARGET_SSH_PORT` are active.
2. **OpenSSH Configuration**: Verifies effective `sshd -T` flags (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`).
3. **Host Firewall**: Verifies UFW / firewalld active enforcement with default incoming deny.
4. **Outgoing DoH & Egress Block**: Verifies that local DoH (`dig @127.0.0.1 example.com`) succeeds while external plaintext queries (`dig @8.8.8.8 example.com`) are dropped on WAN.
5. **Kernel Parameters**: Confirms `tcp_syncookies`, `kptr_restrict`, `bbr`, and `rp_filter`.
6. **MAC Security**: Confirms AppArmor or SELinux (Enforcing) status.
7. **Nginx Reverse Proxy**: Validates `nginx -t`, worker sandboxing, and modern TLS.
8. **Fail2ban**: Validates jail status with `backend = systemd`.
9. **Audit Subsystem**: Validates `auditctl` rules for identity and configuration tracking.
10. **Backup Integrity**: Confirms snapshot and manifest validity.
11. **Identity & Access Management (IAM)**: Validates administrator account existence, group membership, passwordless sudo drop-in, authorized SSH keys, and root baseline security.
12. **Lynis Compliance Audit**: Automated quick security assessment.

---

## 8. Verified Test Matrix (Live Targets)

| Target Node | Target OS | Kernel | SSH Mechanism | Firewall & MAC | Verification Score |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vps-ubuntu-22.04` | Ubuntu 22.04 LTS | Linux 5.15+ | `ssh.service` | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-ubuntu-24.04` | Ubuntu 24.04 LTS | Linux 6.8+ | `ssh.service` (migrated) | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-ubuntu-26.04` | Ubuntu 26.04 LTS | Linux 6.11+ | `ssh.service` | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-debian-11` | Debian 11 (Bullseye) | Linux 5.10+ | `ssh.service` | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-debian-12` | Debian 12 (Bookworm) | Linux 6.1+ | `ssh.service` | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-debian-13` | Debian 13 (Trixie) | Linux 6.12+ | `ssh.service` | UFW + AppArmor | **30/30 Passed (100%)** |
| `vps-almalinux-9` | AlmaLinux 9 | Linux 5.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Passed (100%)** |
| `vps-almalinux-10.2` | AlmaLinux 10.2 | Linux 6.12+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Passed (100%)** |
| `vps-centos-9-stream` | CentOS Stream 9 | Linux 5.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Passed (100%)** |
| `vmware-fedora-45` | Fedora 45 (Rawhide) | Linux 6.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Passed (100%)** |

---

## 9. Continuous Integration & Quality Gates

The repository enforces automated continuous integration quality gates across both branches:
- **Bash Syntax Validation**: Verified via `bash -n` across all shell scripts.
- **ShellCheck Compliance**: Static analysis verified with zero warnings (`shellcheck -x -e SC1090,SC1091`).
- **Automated Test Suite**: 138/138 unit tests verified clean (`tests/run_tests.sh`).
- **Zero Magic Numbers Invariant**: Audited via `.agents/scripts/audit-magic-numbers.sh`.
- **Documentation Synchronization**: Audited via `.agents/scripts/audit-doc-sync.sh`.
- **GitHub Production Standards**: Audited via `.agents/scripts/audit-github.sh`.
- **Main Branch Gatekeeper**: Cross-distro verification across 10 mandatory Linux OS targets (`.agents/scripts/gatekeeper-main.sh`).

---

## 10. Dual-Branch Strategy & Release Governance

```mermaid
flowchart TD
    subgraph Development ["Active Development & Feature Delivery"]
        F1["feat/* (Feature Branch)"] --> PR1["PR to develop"]
        B1["fix/* (Bugfix Branch)"] --> PR1
        PR1 --> CI1["CI Quality Gate<br/>• bash -n<br/>• ShellCheck (0 warnings)<br/>• Unit Tests (138/138 PASS)<br/>• Zero Magic Numbers Audit<br/>• Documentation Sync Audit"]
        CI1 --> DEV["develop Branch<br/>(Integration / Pre-Release)"]
    end

    subgraph ReleasePromotion ["Release Promotion & Governance"]
        DEV --> REL_PREP["Release Preparation<br/>1. Run OS Matrix (10/10 PASS)<br/>2. Bump SemVer: release-version.sh<br/>3. Update CHANGELOG.md & VERSION"]
        REL_PREP --> PR2["Fast-Forward / Release PR to main"]
        PR2 --> GATE["Main Branch Gatekeeper<br/>• gatekeeper-main.sh<br/>• os-matrix-state.json verified"]
        GATE --> MAIN["main Branch<br/>(Production Immutable Source)"]
    end

    subgraph Distribution ["Distribution & Releases"]
        MAIN --> TAG["Annotated Git Tag<br/>(vMAJOR.MINOR.PATCH)"]
        TAG --> GH_REL["GitHub Actions Release Workflow<br/>• Build Tarball Distribution<br/>• Compute SHA-256 Checksums<br/>• Publish GitHub Release"]
    end
```

### Branching Architecture
- **`develop` Branch (Integration Line)**: Continuous integration for features and fixes. Developers branch off `develop` (`feat/*`, `fix/*`). Merges into `develop` require passing the full CI quality gate.
- **`main` Branch (Production Line)**: Canonical, immutable source of truth. Direct commits and force-pushes are strictly prohibited. Updates require 10/10 PASS status across all 10 OS targets via `.agents/scripts/gatekeeper-main.sh`.

### Semantic Versioning & GitHub Releases
- Adheres strictly to **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Automated version bumps via `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Automated release workflow (`.github/workflows/release.yml`) triggered on tag `v*.*.*`: packages `linux-hardening-setup.tar.gz`, calculates `SHA-256` checksums into `SHA256SUMS`, and publishes the GitHub Release.

### Standard Operating Procedures (SOP)
- **SOP-1: Feature Delivery**: Branch from `develop` -> implement -> validate (`shellcheck`, `tests/run_tests.sh`, audits) -> merge into `develop`.
- **SOP-2: Release Promotion**: Verify 10-OS Matrix (`gatekeeper-main.sh --summary`) -> bump version (`release-version.sh --bump <type>`) -> fast-forward merge into `main` -> verify Gatekeeper (`gatekeeper-main.sh --branch main`) -> push tag (`git push origin vX.Y.Z`).
- **SOP-3: Production Hotfix**: Branch from `main` (`hotfix/*`) -> apply fix -> record matrix clearance -> bump patch -> merge into `main` & tag -> backport to `develop`.
