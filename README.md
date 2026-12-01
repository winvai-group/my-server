# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Production-grade, modular, and idempotent Bash automation suite for provisioning and hardening Linux servers hosting web services, reverse proxies, and VPN workloads. Adheres strictly to **CIS Linux Benchmarks**, **NIST SP 800-123**, and official operating system documentation.

---

## 1. Operating System Compatibility & Test Matrix

The project is engineered and validated **exclusively** for the following Ubuntu LTS releases:

| Distribution | Supported Versions | Init / Service Manager | Firewall Engine | Mandatory Access Control | Package Manager |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `apt` (socket-activated OpenSSH, journald Fail2ban) |

> [!IMPORTANT]
> **Main Branch Gatekeeper Invariant**: Updating or merging into the `main` branch is strictly gated. Both canonical Ubuntu LTS targets (`ubuntu-24.04`, `ubuntu-26.04`) must pass both `docker_smoke` and sequential VMware `real_host_e2e` verification for the active `code_tree_hash`.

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
│   ├── phase2_ssh.sh             # Phase 2: OpenSSH hardening, drop-ins, systemd socket activation migration
│   ├── phase3_perimeter.sh       # Phase 3: Strict 3-port firewall (80, 443, custom SSH), Fail2ban
│   ├── phase4_kernel.sh          # Phase 4: Kernel sysctl parameters, BBR, anti-spoofing, rp_filter
│   ├── phase5_doh_nginx.sh       # Phase 5: Outgoing DoH (dnscrypt-proxy), port 53 block, Nginx reverse proxy
│   ├── phase5_nginx.sh           # Phase 5 (Nginx): Reverse proxy hardening, sandboxing, and port-conflict preservation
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

<!-- BEGIN_SERVER_CONF_VARS -->

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `EXECUTION_MODE` | `remote` | Execution mode: 'remote' when running deploy.sh from an admin workstation, or 'local' when running setup.sh directly on the destination server. |
| `SERVER_IP` | `203.0.113.10` | Target server IP address or FQDN (IPv4 or IPv6). Examples: "203.0.113.10", "198.51.100.25", "node1.example.com" |
| `SSH_PORT` | `22` | Active SSH connection port used by deploy.sh for remote connection. Set to 22 (or INITIAL_SSH_PORT) for initial deployment on a fresh server. For repeated execution / re-runs on an already hardened server, change to your hardened port (e.g., 2222 or TARGET_SSH_PORT). If left empty, deploy.sh defaults to INITIAL_SSH_PORT. |
| `INITIAL_SSH_PORT` | `22` | Initial SSH port currently active on the target server prior to hardening. Examples: 22, 2222 |
| `SSH_USER` | *(empty)* | Active user account to establish SSH connection: Set to TARGET_ADMIN_USER for repeated runs after hardening when root login is disabled. If empty, deploy.sh defaults to INITIAL_USER. |
| `INITIAL_USER` | `ubuntu` | Initial user account to establish the first connection. Ubuntu defaults: "ubuntu" (Cloud VM), "root" (Bare-metal / DigitalOcean), or your pre-provisioned sudo administrator account. |
| `INITIAL_AUTH_METHOD` | `password` | Authentication method for the initial connection: - "key": Use an SSH private key located at INITIAL_SSH_KEY_PATH. - "password": Use password authentication (read securely from prompt or INITIAL_PASSWORD). - "key_with_passphrase": Use an SSH private key with passphrase prompt. - "interactive": OpenSSH prompts interactively. |
| `INITIAL_SSH_KEY_PATH` | *(empty)* | Path to the private SSH key on the local machine (if INITIAL_AUTH_METHOD="key"). Example: "${HOME}/.ssh/id_ed25519" |
| `INITIAL_PASSWORD` | *(empty)* | Initial login password for INITIAL_USER. SECURITY TIP: Leave this empty to trigger a secure hidden interactive prompt (read -s), or pass via environment variable INITIAL_PASSWORD=... |
| `INITIAL_PRIVILEGE_ESCALATION` | `sudo_password` | Method of privilege escalation to root during initial execution: - "none": INITIAL_USER is already root (EUID=0). - "sudo_nopasswd": INITIAL_USER has passwordless sudo access. - "sudo_password": INITIAL_USER requires sudo password to elevate. - "su": Elevate via 'su -' (requires root password). |
| `SUDO_PASSWORD` | *(empty)* | Sudo/root password for INITIAL_USER (if INITIAL_PRIVILEGE_ESCALATION="sudo_password"). SECURITY TIP: Leave empty to prompt or reuse INITIAL_PASSWORD if identical. |
| `SSH_EXTRA_OPTS` | `-o StrictHostKeyChecking=accept-new` | Extra SSH connection options for bastion hosts, proxies, or specific ciphers. Example: "-o ProxyJump=bastion.example.com -o ServerAliveInterval=15" |
| `TARGET_ADMIN_USER` | `secadmin` | Dedicated non-root administrator account created and granted sudo/wheel. Root login will be completely disabled. |
| `ALLOW_PASSWORDLESS_SUDO` | `false` | Grant passwordless sudo (NOPASSWD:ALL) to TARGET_ADMIN_USER. SECURITY WARNING: Set to "false" in production so sudo elevation requires an account password. Set to "true" only if non-interactive automated re-runs via sudo_nopasswd are required (or ensure TARGET_ADMIN_USER has an interactive password configured). |
| `TARGET_ADMIN_PASSWORD_HASH` | *(empty)* | Optional pre-hashed password for TARGET_ADMIN_USER (never enter plaintext). Required on fresh root-only servers when ALLOW_PASSWORDLESS_SUDO="false" so sudo works. Generate with: openssl passwd -6  (or: mkpasswd -m sha-512) Wrap in single quotes so '$' is not expanded by Bash, e.g.: '$6$...' or '$y$...'. |
| `TARGET_ADMIN_SSH_PUBKEY` | *(empty)* | Ed25519 or RSA public key string to be authorized for TARGET_ADMIN_USER. Leave empty if using TARGET_ADMIN_SSH_PUBKEY_FILE instead. Example: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... operator@workstation" |
| `TARGET_ADMIN_SSH_PUBKEY_FILE` | `${HOME}/.ssh/id_ed25519.pub` | Path to a public key file on the local deployment machine. Used if TARGET_ADMIN_SSH_PUBKEY is left blank. |
| `TARGET_SSH_PORT` | `2222` | Hardened SSH listening port. MUST NOT be 22 (PORT_SSH_DEFAULT), 80, 443, or within ephemeral ranges (32768-60999). Recommended values: 2222, 5022, 52222 |
| `SSH_ALLOW_TCP_FORWARDING` | `no` | Allow SSH TCP port forwarding (AllowTcpForwarding: "no" or "yes"). Default "no" prevents SSH tunneling abuse; set "yes" only if SSH port forwarding is needed. |
| `TARGET_HOSTNAME` | `server.hardened.local` | System FQDN hostname. Examples: "web01.example.com", "gateway.infra.internal" |
| `TARGET_TIMEZONE` | `UTC` | System timezone configuration (UTC strictly recommended for log coherence). |
| `PRIMARY_DOMAIN` | `server.hardened.local` | Primary domain name served by Nginx HTTPS. Example: "app.example.com" |
| `ADDITIONAL_DOMAINS` | *(empty)* | Additional space-separated domains or subdomains (optional). Example: "api.example.com static.example.com" |
| `NGINX_BACKEND_HOST` | `127.0.0.1` | Internal backend host to which Nginx forwards reverse-proxied requests. MUST be loopback or internal interface. |
| `NGINX_BACKEND_PORT` | `8080` | Internal backend listening TCP port. Example: 8080 (Node.js, Go, Python, or Docker backend) |
| `ENABLE_IP_FORWARDING` | `false` | Enable IP forwarding (net.ipv4.ip_forward) for VPN, WireGuard, or container routing. Values: "false" (strict host), "true" (router / VPN host) |
| `RP_FILTER_MODE` | `auto` | Reverse Path Filtering mode: - "strict": CIS Benchmark default (rp_filter = 1). Best for single-WAN servers. - "loose": (rp_filter = 2). Required for multi-homed / VMware / asymmetric routing. - "auto": Detects multi-homed interfaces automatically and sets loose mode if needed. |
| `ALLOW_CLOUD_DNS_IP` | *(empty)* | Optional Cloud Metadata / DNS IP to allow plaintext egress (if required by AWS/GCP). Example: "169.254.169.254" or "169.254.169.253" (leave empty for strict egress) |
| `DOH_UPSTREAM_SERVERS` | `quad9-doh-ip4-filter-pri cloudflare` | Upstream DoH servers used by dnscrypt-proxy. Space-separated list of recognized server stamps (Quad9, Cloudflare, etc.). |
| `DOH_BOOTSTRAP_RESOLVERS` | `9.9.9.9:53,1.1.1.1:53` | Static IP bootstrap resolvers used by dnscrypt-proxy to resolve initial DoH endpoints. Comma-separated list with port 53. |
| `TEST_EXTERNAL_DNS_IP` | `8.8.8.8` | External DNS IP used by the post-hardening verification suite to verify WAN port 53 egress blocking. Must be an external IP outside of DOH_BOOTSTRAP_RESOLVERS and ALLOW_CLOUD_DNS_IP. |
| `DOH_LISTEN_PORT` | `53` | Local DoH listener port on 127.0.0.1 (default: 5353 or 53). |
| `JOURNALD_MAX_USE` | `500M` | Maximum disk usage capped for systemd-journald logs. Examples: "250M", "500M", "1G" |
| `RESTIC_REPOSITORY` | `/var/backups/restic-repo` | Restic encrypted backup destination repository. Local path, SFTP path, or object storage URL. Examples: "/var/backups/restic-repo", "s3:s3.amazonaws.com/my-backup-bucket" |
| `BACKUP_RETENTION_DAYS` | `30` | Retention duration for snapshots in days. |

<!-- END_SERVER_CONF_VARS -->

All operational parameters are declared exclusively in `config/server.conf`. The codebase adheres strictly to the **Zero Magic Numbers** invariant:
- All protocol defaults and system baselines are defined in `lib/constants.sh` (`readonly PORT_HTTP=80`, `readonly PORT_HTTPS=443`, `readonly PORT_SSH_DEFAULT=22`, `readonly PORT_DNS_PLAINTEXT=53`).
- Dynamic operational parameters are loaded exclusively from `config/server.conf`:
  - `SERVER_IP`: Target host address or FQDN.
  - `SSH_PORT`: Connection SSH port for repeat runs.
  - `INITIAL_USER`: Initial access username (`ubuntu`, `root`, or existing sudo account).
  - `INITIAL_AUTH_METHOD`: Authentication type (`key`, `password`, `key_with_passphrase`).
  - `TARGET_ADMIN_USER`: Dedicated non-root administrator account (default: `secadmin`). Created only when only root exists; otherwise the existing username is preserved, and administrative privilege settings (configurable sudo via `ALLOW_PASSWORDLESS_SUDO`, authorized SSH keys, AllowUsers) and root restrictions (`PermitRootLogin no`) are applied. Both remote deployment (`deploy.sh`) and local setup (`setup.sh`) strictly enforce this resolution.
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
| `deploy.sh` | `--reset-host-keys`| Remove stale `~/.ssh/known_hosts` entries for the target host before connecting |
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

Post-hardening compliance is automatically validated across 12 critical security domains using strict `PASS` / `WARN` / `FAIL` statuses (returning `EXIT_ERR_SECURITY` whenever any mandatory check reports `FAIL`):
1. **Listening Ports**: Confirms `PORT_SSH_DEFAULT` (22) is closed and only HTTP (80), HTTPS (443), and `TARGET_SSH_PORT` are active.
2. **OpenSSH Configuration**: Verifies effective `sshd -T` flags (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, `AllowTcpForwarding`, `LogLevel VERBOSE`, and modern Kex/Ciphers/MACs via `00-hardening.conf`).
3. **Host Firewall**: Verifies UFW active enforcement with default incoming deny (isolated `--phase 3` re-runs automatically preserve Phase 5 DoH port-53 egress rules when active).
4. **Outgoing DoH & Egress Block**: Verifies that local DoH (`dig @127.0.0.1 example.com`) succeeds while external plaintext queries (`dig @8.8.8.8 example.com`) are dropped on WAN.
5. **Kernel Parameters**: Confirms `tcp_syncookies`, `kptr_restrict`, `bbr`, and `rp_filter`.
6. **MAC Security**: Confirms AppArmor enabled/enforcing status.
7. **Nginx Reverse Proxy**: Validates `nginx -t`, worker sandboxing, Host-header protection, and modern ECDHE TLS.
8. **Fail2ban**: Validates jail status (`systemd` backend for `sshd`, file-based log monitoring for Nginx).
9. **Audit Subsystem**: Validates `auditctl` rules for identity and configuration tracking.
10. **Backup & Restic Readiness**: Confirms snapshot `manifest.log` integrity and Restic credentials/timer readiness (defers timer with clear setup guidance if `/etc/restic/password` is unconfigured; supports `RESTIC_FAILURE_WEBHOOK_URL` alerts).
11. **Identity & Access Management (IAM)**: Validates administrator account existence, group membership, sudoers drop-in (`ALLOW_PASSWORDLESS_SUDO`), authorized SSH keys, and root baseline security.
12. **Lynis Compliance Audit**: Automated quick security assessment.

---

## 8. Verified Test Matrix (Ubuntu 24.04 & 26.04 LTS VMware & Docker Targets)

| Target ID | VMware Clone Node | Target OS | SSH Mechanism | Firewall & MAC | Verification Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `clone-test-u2404ser64b` | Ubuntu 24.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E |
| `ubuntu-26.04` | `clone-test-u2604ser64b` | Ubuntu 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E |
| **CD Target** | Any `*.conf` server (VPS / bare-metal / VM) or `clone-dev-u2604ser64b` | Ubuntu 24.04 / 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Post-release Content Delivery (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`) |

> [!NOTE]
> Local VMware connection parameters and clone credentials live strictly in git-ignored `config/vmware-lab.conf` (copy from `config/vmware-lab.conf.example`). `.agents/scripts/run-vmware-matrix.sh` runs strictly one clean `clone-*` VM at a time and blocks any operation against `test-*` golden templates. For server-agnostic Continuous Delivery to any VPS, bare-metal host, cloud VM, or local VM, use `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (`make cd CD_CONFIG=<path/to/server.conf>`).

---

## 9. Continuous Integration, DevSecOps & Developer Experience

The repository enforces a fail-fast staged CI/CD pipeline (`.github/workflows/ci.yml`), supply-chain release integrity (`.github/workflows/release.yml`), and opt-in Staging VPS verification (`.github/workflows/staging-verify.yml`):

1. **Stage 1 — Fast Lint & Security Audits**:
   - **Bash Syntax & Style**: `bash -n`, `shfmt` Google Shell Style check (`.agents/scripts/format-code.sh --check`), and `shellcheck -x -e SC1090,SC1091` across all scripts and `tests/*.sh`.
   - **YAML & Workflow Validation**: `yamllint` (`.yamllint.yml`) and `actionlint` across `.github/workflows/`.
   - **Secret & Invariant Audits**: Gitleaks credential scan (`.agents/scripts/audit-secrets.sh`), Zero Magic Numbers (`.agents/scripts/audit-magic-numbers.sh`), Documentation Sync (`.agents/scripts/audit-doc-sync.sh`), and GitHub Readiness (`.agents/scripts/audit-github.sh`).
2. **Stage 2 — Unit Tests, Coverage & Security Scan**:
   - **Automated Test Suite**: All test modules pass cleanly (`tests/run_tests.sh`), with `kcov` line coverage uploaded as a CI artifact (`.agents/scripts/run-coverage.sh`).
   - **Trivy Scan**: Filesystem, misconfiguration, and secret scan across templates, workflows, and configurations.
3. **Stage 3 — Ubuntu LTS Docker Matrix & Sequential VMware Gatekeeper**:
   - **PR -> `develop`**: Dry-run (`setup.sh --dry-run`, `deploy.sh --local --dry-run`) and unit test execution across both Ubuntu LTS container images (`ubuntu:24.04`, `ubuntu:26.04`).
   - **PR `develop -> main`**: Sequential E2E verification across clean Ubuntu LTS VMware clones (`.agents/scripts/run-vmware-matrix.sh`), cleared by `.agents/scripts/gatekeeper-main.sh --branch main`.

### Local Developer Experience (`Makefile` & `pre-commit`)
- Run `make help` for standardized local commands (`make lint`, `make test`, `make coverage`, `make audit`, `make audit-secrets`, `make matrix-dry-run`, `make vmware-dry-run`, `make vmware-matrix`, `make cd CD_CONFIG=<path>`, `make cd-dry-run CD_CONFIG=<path>`, `make vmware-cd`, `make worktree-clean`, `make hooks`).
- Install Git hooks via `make hooks` (`.agents/hooks/install-git-hooks.sh`) or use `.pre-commit-config.yaml` (`pre-commit install`).
- Bootstrap GitHub `staging` environment and auto-delete merged branches (`delete_branch_on_merge=true`) via `make github-bootstrap` (`.agents/scripts/bootstrap-github.sh`).
- Clean up merged agent worktrees via `.agents/scripts/worktree-cleanup.sh --prune`.
- Architectural decisions are documented in `docs/adr/`.

---

## 10. Dual-Branch Strategy & Release Governance

```mermaid
flowchart TD
    subgraph Development ["Active Development & Worktree Delivery"]
        F1["New worktree from origin/develop"] --> PR1["PR to develop (Squash & Merge)"]
        PR1 --> CI1["GitHub CI Gate<br/>• bash -n, shfmt, ShellCheck<br/>• Unit Tests + kcov + Trivy<br/>• Ubuntu 24.04 & 26.04 Docker Smoke<br/>• Auto-delete branch on merge"]
        CI1 --> DEV["develop Branch<br/>(Integration / Release Candidate)"]
    end

    subgraph ReleasePromotion ["VMware Sequential E2E & Release Promotion"]
        DEV --> REL_PREP["Release Preparation<br/>1. VMware Ubuntu 24.04 & 26.04 Sequential E2E (1 VM at a time)<br/>2. Bump SemVer: release-version.sh<br/>3. Update CHANGELOG.md & VERSION"]
        REL_PREP --> PR2["Release PR develop -> main (Merge Commit)"]
        PR2 --> GATE["Main Branch Gatekeeper<br/>• gatekeeper-main.sh (2/2 Docker + 2/2 VMware)<br/>• code_tree_hash verified"]
        GATE --> MAIN["main Branch<br/>(Production Immutable Source)"]
    end

    subgraph Distribution ["Distribution, Releases & CD"]
        MAIN --> TAG["Annotated Git Tag (vMAJOR.MINOR.PATCH)"]
        TAG --> GH_REL["GitHub Release + SBOM + SHA256SUMS"]
        MAIN --> CD["Generic CD: run-cd-deploy.sh --config server.conf"]
    end
```

### Branching Architecture
- **`develop` Branch (Integration Line)**: Continuous integration for agent worktree tasks. Ephemeral worktree branches start from `origin/develop`, pass CI, merge via **Squash & Merge**, and are deleted automatically.
- **`main` Branch (Production Line)**: Canonical, immutable source of truth. Direct commits and force-pushes are strictly prohibited. Promotions enter via **Merge Commit** PR from `develop` and require 2/2 `docker_smoke` + 2/2 `real_host_e2e` PASS via `.agents/scripts/gatekeeper-main.sh`.

### Semantic Versioning & GitHub Releases
- Adheres strictly to **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Automated version bumps via `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Automated release workflow (`.github/workflows/release.yml`) triggered on tag `v*.*.*`: validates `VERSION` parity, packages `linux-hardening-setup.tar.gz`, generates a CycloneDX SBOM, computes `SHA-256` checksums into `SHA256SUMS`, attests build provenance (for public repositories), and publishes the GitHub Release.
- Server-agnostic CD runner (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`, or `make cd CD_CONFIG=<path>`), sequential VMware E2E & optional VMware lab CD (`.agents/scripts/run-vmware-matrix.sh`), plus optional manual Staging VPS verification (`.github/workflows/staging-verify.yml`).

### Standard Operating Procedures (SOP)
- **SOP-1: Worktree Feature Delivery**: Sync with `origin/develop` -> implement -> validate (`make lint test audit audit-secrets`) -> PR to `develop` (Squash & Merge, auto-delete branch) -> `make worktree-clean`.
- **SOP-2: Release Promotion & CD**: Run Ubuntu LTS Docker + sequential VMware E2E (`run-vmware-matrix.sh --reclone`) -> bump version (`release-version.sh --bump <type>`) -> PR `develop -> main` (Merge Commit, Gatekeeper PASS) -> tag `vX.Y.Z` on `main` -> CD deploy to any target server (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` or `make cd CD_CONFIG=<path>`; optional VMware lab CD: `run-vmware-matrix.sh --cd`).
- **SOP-3: Production Hotfix**: Branch `hotfix/*` from `main` -> fix & verify Docker + VMware -> bump patch -> PR into `main` (Merge Commit) & tag -> backport PR to `develop`.
