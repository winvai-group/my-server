# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Production-grade, modular, and idempotent Bash automation suite for provisioning and hardening Linux servers hosting web services, reverse proxies, and VPN workloads. Adheres strictly to **CIS Linux Benchmarks**, **NIST SP 800-123**, and official operating system documentation.

---

## Table of Contents

- [1. Operating System Compatibility & Test Matrix](#1-operating-system-compatibility--test-matrix)
- [2. Architecture & Modular Layout](#2-architecture--modular-layout)
- [3. Configuration Management & Zero Magic Numbers](#3-configuration-management--zero-magic-numbers)
- [4. Quick Start, Practical `*.conf` Examples & Execution Scenarios](#4-quick-start-practical-conf-examples--execution-scenarios)
- [5. CLI Options Reference](#5-cli-options-reference)
- [6. Atomic Backup & Rollback Subsystem](#6-atomic-backup--rollback-subsystem)
- [7. Automated Verification Suite (`lib/verify.sh`)](#7-automated-verification-suite-libverifysh)
- [8. Verified Test Matrix (Ubuntu 24.04 & 26.04 LTS VMware & Docker Targets)](#8-verified-test-matrix-ubuntu-2404--2604-lts-vmware--docker-targets)
- [9. Continuous Integration, DevSecOps & Developer Experience](#9-continuous-integration-devsecops--developer-experience)
- [10. Dual-Branch Strategy & Release Governance](#10-dual-branch-strategy--release-governance)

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
├── deploy.sh                         # Remote provisioning orchestrator (with auto repeat-run detection)
├── setup.sh                          # Main orchestrator (for local server execution)
├── Makefile                          # Unified DX & workflow automation targets
├── VERSION                           # Single source of truth for active SemVer
├── CHANGELOG.md                      # Keep a Changelog release history
├── CONTRIBUTING.md                   # Contribution & dual-branch development guide
├── SECURITY.md                       # Supported versions & vulnerability disclosure policy
├── LICENSE                           # MIT License
├── AGENTS.md                         # Master agent operational invariants
├── GEMINI.md                         # Workspace invariant summary
├── config/
│   ├── server.conf.example           # Fully commented universal configuration template
│   ├── vmware-lab.conf.example       # VMware Workstation sequential lab config template
│   └── server.conf                   # Active server configuration (git-ignored)
├── lib/
│   ├── constants.sh                  # Named constants & protocols (Zero Magic Numbers)
│   ├── common.sh                     # Shared helpers, atomic backup, rollback, config validator, apt lock wait
│   ├── deploy_ssh.sh                 # SSH/SCP transport, host-key cleanup, SSH- banner/key probing
│   ├── deploy_profile.sh             # Zero-edit repeat-run detection, candidate admin & sudo resolution
│   ├── detect_os.sh                  # Ubuntu LTS OS detection & system checks
│   ├── phase1_iam.sh                 # Phase 1: Base updates, auto-swap, cloud-init sync, IAM, SSH key, NTP, hostname
│   ├── phase2_ssh.sh                 # Phase 2: OpenSSH hardening (00-hardening.conf), systemd socket migration
│   ├── phase3_perimeter.sh           # Phase 3: Strict 3-port UFW firewall (80, 443, custom SSH), Fail2ban
│   ├── phase4_kernel.sh              # Phase 4: Kernel sysctl parameters, BBR, anti-spoofing, rp_filter
│   ├── phase5_doh_nginx.sh           # Phase 5: Outgoing DoH (dnscrypt-proxy), port 53 egress block
│   ├── phase5_nginx.sh               # Phase 5 (Nginx): Reverse proxy hardening, systemd sandbox, HTTP/2 auto-detect
│   ├── phase6_audit.sh               # Phase 6: auditd rules, journald limits, Lynis, Restic backup
│   ├── verify.sh                     # Post-hardening compliance verification orchestrator (12 security domains)
│   ├── verify_network.sh             # Verification domain checks: sockets, sshd -T, UFW/APT pin, DoH UDP/TCP, Fail2ban
│   └── verify_system.sh              # Verification domain checks: sysctl/apport, MAC, Nginx, auditd, Restic, IAM, hosts, Lynis
├── templates/
│   ├── audit/                        # auditd rules templates
│   ├── dnscrypt/                     # dnscrypt-proxy.toml template
│   ├── fail2ban/                     # Fail2ban jail.local template
│   ├── journald/                     # systemd-journald 99-limits.conf template
│   ├── nginx/                        # Nginx hardening, HTTP/HTTPS vhosts, security headers, VPN stream templates
│   ├── restic/                       # Restic backup script, systemd service, and timer templates
│   └── sysctl/                       # Kernel 99-hardening.conf sysctl template
├── tests/                            # Modular automated Bash unit & integration test suite
│   ├── framework.sh                  # Shared assertion & test harness
│   └── run_tests.sh                  # Master test suite runner (test_*.sh)
├── docs/
│   ├── COLOCATED_CONTAINERS.md       # Co-located Docker / Supabase Stack hosting profile guide
│   ├── COLOCATED_CONTAINERS_RU.md    # Co-located container profile guide (Russian)
│   └── adr/                          # Architecture Decision Records (0001, 0002)
├── .agents/                          # Agent governance, hooks, skills, knowledge & automation
│   ├── AGENTS.md                     # Agent directory specification
│   ├── hooks.json                    # Lifecycle hook configuration (SessionStart, PreToolUse)
│   ├── hooks/                        # Lifecycle & Git hooks (git-hooks/, install-git-hooks.sh, pre-tool-check.sh)
│   ├── rules/                        # Enforced invariants (01..08)
│   ├── skills/                       # Agent procedural runbooks
│   ├── knowledge/                    # Ubuntu LTS quirks, os-matrix-state.json, server-conf-descriptions-ru.json
│   └── scripts/                      # Automation scripts & helpers (lib/, dev-workflow.sh, run-cd-deploy.sh, etc.)
└── .github/                          # CI/CD workflows (ci.yml, release.yml, staging-verify.yml), Dependabot, templates
```

---

## 3. Configuration Management & Zero Magic Numbers

<!-- BEGIN_SERVER_CONF_VARS -->

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `EXECUTION_MODE` | `remote` | Execution mode: 'remote' when running deploy.sh from an admin workstation, or 'local' when running setup.sh directly on the destination server. |
| `SERVER_IP` | `203.0.113.10` | Target server IP address or FQDN (IPv4 or IPv6). Examples: "203.0.113.10", "198.51.100.25", "node1.example.com" |
| `SSH_PORT` | `22` | Optional active SSH connection port override for deploy.sh (usually unnecessary). Leave at 22 (or empty): deploy.sh automatically detects hardened repeat runs on TARGET_SSH_PORT. Set explicitly only to force a specific port override. |
| `INITIAL_SSH_PORT` | `22` | Initial SSH port currently active on the target server prior to hardening. Examples: 22, 2222 |
| `SSH_USER` | *(empty)* | Optional active SSH user override for deploy.sh (usually unnecessary). Leave empty: deploy.sh automatically resolves INITIAL_USER on initial runs and candidate admin accounts (INITIAL_USER / TARGET_ADMIN_USER) on repeat runs. |
| `INITIAL_USER` | `ubuntu` | Initial user account to establish the first connection. Ubuntu defaults: "ubuntu" (Cloud VM), "root" (Bare-metal / DigitalOcean), or your pre-provisioned sudo administrator account. |
| `INITIAL_AUTH_METHOD` | `password` | Authentication method for the initial connection: - "key": Use an SSH private key located at INITIAL_SSH_KEY_PATH. - "password": Use password authentication (read securely from prompt or INITIAL_PASSWORD). - "key_with_passphrase": Use an SSH private key with passphrase prompt. - "interactive": OpenSSH prompts interactively. |
| `INITIAL_SSH_KEY_PATH` | *(empty)* | Path to the private SSH key on the local machine (if INITIAL_AUTH_METHOD="key"). Example: "${HOME}/.ssh/id_ed25519" |
| `INITIAL_PASSWORD` | *(empty)* | Initial login password for INITIAL_USER. SECURITY TIP: Leave this empty to trigger a secure hidden interactive prompt (read -s), or pass via environment variable INITIAL_PASSWORD=... |
| `INITIAL_PRIVILEGE_ESCALATION` | `sudo_password` | Method of privilege escalation to root during initial execution: - "none": INITIAL_USER is already root (EUID=0). - "sudo_nopasswd": INITIAL_USER has passwordless sudo access. - "sudo_password": INITIAL_USER requires sudo password to elevate. - "su": Elevate via 'su -' (requires root password). |
| `SUDO_PASSWORD` | *(empty)* | Sudo/root password for INITIAL_USER (if INITIAL_PRIVILEGE_ESCALATION="sudo_password"). SECURITY TIP: Leave empty to prompt or reuse INITIAL_PASSWORD if identical. |
| `SSH_EXTRA_OPTS` | `-o StrictHostKeyChecking=yes` | Extra SSH connection options for bastion hosts, proxies, or specific ciphers. Example: "-o ProxyJump=bastion.example.com -o ServerAliveInterval=15" |
| `TARGET_ADMIN_USER` | `secadmin` | Dedicated non-root administrator account created and granted sudo. Root login will be completely disabled. |
| `ALLOW_PASSWORDLESS_SUDO` | `false` | Grant passwordless sudo (NOPASSWD:ALL) to TARGET_ADMIN_USER. SECURITY WARNING: Set to "false" in production so sudo elevation requires an account password. Anti-lockout note (lib/phase1_iam.sh -> ensure_sudo_anti_lockout()): if TARGET_ADMIN_USER is a newly created account with an empty TARGET_ADMIN_PASSWORD_HASH (locked/empty status L/LK/NP) and ALLOW_PASSWORDLESS_SUDO="false", deployment intentionally aborts before Phase 2 disables root login. For automated CD / co-located stacks, either set "true" (SSH key auth only), provide TARGET_ADMIN_PASSWORD_HASH, or reuse an existing sudo-enabled INITIAL_USER with a password. |
| `TARGET_ADMIN_PASSWORD_HASH` | *(empty)* | Optional pre-hashed password for TARGET_ADMIN_USER (never enter plaintext). Required on fresh root-only servers when ALLOW_PASSWORDLESS_SUDO="false" so ensure_sudo_anti_lockout() passes. Generate with: openssl passwd -6  (or: mkpasswd -m sha-512) Wrap in single quotes so '$' is not expanded by Bash, e.g.: '$6$...' or '$y$...'. |
| `TARGET_ADMIN_SSH_PUBKEY` | *(empty)* | Ed25519 or RSA public key string to be authorized for TARGET_ADMIN_USER. Leave empty if using TARGET_ADMIN_SSH_PUBKEY_FILE instead. Example: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... operator@workstation" |
| `TARGET_ADMIN_SSH_PUBKEY_FILE` | `${HOME}/.ssh/id_ed25519.pub` | Path to a public key file on the local deployment machine. Used if TARGET_ADMIN_SSH_PUBKEY is left blank. |
| `TARGET_SSH_PORT` | `2222` | Hardened SSH listening port. MUST NOT be 22 (PORT_SSH_DEFAULT), 80, 443, or within ephemeral ranges (32768-60999). Recommended values: 2222, 5022, 52222 |
| `SSH_ALLOW_TCP_FORWARDING` | `no` | Allow SSH TCP port forwarding (AllowTcpForwarding: "no", "local", or "yes"). - "no" (default): strictly disables all TCP forwarding (standalone hardening). - "local": recommended for co-located Docker/Supabase stacks (e.g., Supabase Studio MCP under MCP_MODE="ssh-tunnel" bound to 127.0.0.1); permits client-initiated local loopback forwarding (ssh -L) while keeping GatewayPorts no and PermitTunnel no (blocking reverse/exposed ssh -R forwarding). - "yes": enables full TCP port forwarding (use only if explicitly required). |
| `TARGET_HOSTNAME` | `server.hardened.local` | System FQDN hostname. Examples: "web01.example.com", "gateway.infra.internal" |
| `TARGET_TIMEZONE` | `UTC` | System timezone configuration (UTC strictly recommended for log coherence). |
| `ENABLE_HOST_NGINX` | `true` | Enable host Nginx reverse proxy on ports 80/443: - "true" (default): install, harden, and run host nginx.service on ports 80/443 (with host-neutral port-conflict protection if an external listener already owns those ports). - "false": recommended for co-located containerized edge proxies (e.g., Supabase Stack Nginx container); keeps host nginx.service stopped and disabled so ports 80/443 remain free while UFW still permits inbound 80/tcp and 443/tcp. |
| `PRIMARY_DOMAIN` | `server.hardened.local` | Primary domain name served by Nginx HTTPS. Example: "app.example.com" |
| `ADDITIONAL_DOMAINS` | *(empty)* | Additional space-separated domains or subdomains (optional). Example: "api.example.com static.example.com" |
| `NGINX_BACKEND_HOST` | `127.0.0.1` | Internal backend host to which Nginx forwards reverse-proxied requests. MUST be loopback or internal interface. |
| `NGINX_BACKEND_PORT` | `8080` | Internal backend listening TCP port. Example: 8080 (Node.js, Go, Python, or Docker backend) |
| `ENABLE_IP_FORWARDING` | `false` | Enable IP forwarding (net.ipv4.ip_forward) in /etc/sysctl.d/99-zz-hardening.conf. Values: "false" (strict standalone host), "true" (required for Docker bridge networking, DOCKER-USER isolation, VPN/WireGuard, and co-located Supabase containers). Load-order caveat: 99-zz-hardening.conf sorts after /etc/sysctl.d/99-supabase-stack.conf (and most 99-*.conf files); if set to "false", systemd-sysctl reloads or reboots will overwrite net.ipv4.ip_forward back to 0. |
| `RP_FILTER_MODE` | `auto` | Reverse Path Filtering mode: - "strict": CIS Benchmark default (rp_filter = 1). Best for single-WAN servers. - "loose": (rp_filter = 2). Required for multi-homed / VMware / asymmetric routing. - "auto": Detects multi-homed interfaces automatically and sets loose mode if needed. |
| `ALLOW_CLOUD_DNS_IP` | *(empty)* | Optional Cloud Metadata / DNS IP to allow plaintext egress (if required by AWS/GCP). Example: "169.254.169.254" or "169.254.169.253" (leave empty for strict egress) |
| `PROTECT_UFW_APT_PIN` | `true` | Protect UFW from silent APT removal via /etc/apt/preferences.d/99-hardening-firewall (Pin-Priority: -1 on iptables-persistent/netfilter-persistent). Keeps ufw eligible for security upgrades while failing loudly if any package tries to replace it. |
| `FAIL2BAN_BANACTION` | `ufw` | Fail2ban firewall banaction backend: "ufw" (default), "nftables-multiport", or "iptables-multiport". |
| `FAIL2BAN_ENABLE_NGINX_JAILS` | `auto` | Conditional Fail2ban Nginx jails ([nginx-http-auth], [nginx-botsearch]): - "auto" (default): enable only when ENABLE_HOST_NGINX="true". - "false": disable Nginx jails and skip placeholder /var/log/nginx log files. - "true": force-enable Nginx jails (e.g., when containerized proxy logs are mounted on host). |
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
  - `ALLOW_PASSWORDLESS_SUDO` & `TARGET_ADMIN_PASSWORD_HASH`: In `lib/phase1_iam.sh`, `ensure_sudo_anti_lockout()` intentionally aborts deployment if `ALLOW_PASSWORDLESS_SUDO="false"` while `TARGET_ADMIN_USER` is a newly created account with an empty `TARGET_ADMIN_PASSWORD_HASH` (locked/empty status `L`/`LK`/`NP`), preventing permanent `sudo` lockout once Phase 2 disables root login. For automated deployments and re-runs, either set `ALLOW_PASSWORDLESS_SUDO="true"` (with SSH key authentication only), provide a SHA-512/yescrypt hash in `TARGET_ADMIN_PASSWORD_HASH`, or reuse an existing sudo-enabled `INITIAL_USER` that already has a password.
  - `TARGET_SSH_PORT`: Hardened SSH listening port (e.g., 2222).
  - `SSH_ALLOW_TCP_FORWARDING`: Rendered into `/etc/ssh/sshd_config.d/00-hardening.conf` (`"no"` strict standalone default, `"local"` recommended for co-located Docker/Supabase stacks where admin gateways such as Supabase Studio MCP under `MCP_MODE="ssh-tunnel"` bind strictly to `127.0.0.1` — permits client `ssh -L` tunnels while keeping `GatewayPorts no` and `PermitTunnel no` to block reverse `ssh -R` forwarding — or `"yes"`).
  - `ENABLE_HOST_NGINX`: Toggle for host `nginx.service` (`"true"` default standalone web proxy with host-neutral port-conflict protection, `"false"` leaves host `nginx.service` stopped and disabled so ports `80`/`443` remain free for containerized edge proxies such as Supabase Stack's Nginx container while UFW still permits inbound `80/tcp` and `443/tcp`).
  - `ENABLE_IP_FORWARDING`: Written to `/etc/sysctl.d/99-zz-hardening.conf` (`"false"` strict host default, `"true"` required for Docker bridge networking, `DOCKER-USER` perimeter isolation, and VPNs). Because `99-zz-hardening.conf` sorts lexicographically **after** `/etc/sysctl.d/99-supabase-stack.conf` and most third-party `99-*.conf` files, leaving it `"false"` overwrites `net.ipv4.ip_forward` back to `0` on `systemd-sysctl` reload or reboot.
  - `PROTECT_UFW_APT_PIN`: Deploys `/etc/apt/preferences.d/99-hardening-firewall` (`Pin-Priority: -1` on `iptables-persistent`/`netfilter-persistent`) so `ufw` cannot be silently uninstalled by APT.
  - `FAIL2BAN_BANACTION`: Fail2ban ban backend (`"ufw"` default, `"nftables-multiport"`, or `"iptables-multiport"`), verified active before rendering `jail.local`.
  - `FAIL2BAN_ENABLE_NGINX_JAILS`: Controls Fail2ban Nginx jails (`"auto"` enables only when `ENABLE_HOST_NGINX="true"`, `"false"` disables and skips placeholder logs, `"true"` forces enabled).
  - `PRIMARY_DOMAIN`: Primary domain served by Nginx HTTPS.
  - `NGINX_BACKEND_HOST`: Internal backend reverse proxy address (default: `127.0.0.1`).
  - `NGINX_BACKEND_PORT`: Internal application port (e.g., `8080`).
  - `DOH_UPSTREAM_SERVERS`: Verified DoH resolver stamps for Quad9/Cloudflare.
  - `DOH_BOOTSTRAP_RESOLVERS`: Static IP resolvers for initial DoH bootstrap.
  - `JOURNALD_MAX_USE`: Systemd journal disk cap (e.g., `500M`).

---

## 4. Quick Start, Practical `*.conf` Examples & Execution Scenarios

### Step 1: Prepare Configuration
Copy the universal template and customize parameters (strict `0600` permissions, git-ignored):
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
```

> [!TIP]
> **Zero-Edit Repeat Runs**: The **exact same `*.conf` file** works without modification for both initial provisioning and repeat Continuous Delivery (CD) runs. `deploy.sh` runs `detect_connection_profile()` before prompting for credentials: if `INITIAL_SSH_PORT` is closed and `TARGET_SSH_PORT` is open (or `SSH_PORT == TARGET_SSH_PORT`, or initial connection fails while `TARGET_SSH_PORT` accepts SSH key auth), it automatically switches to `TARGET_SSH_PORT`, enforces `"key"` authentication (for both `root` and non-root `INITIAL_USER` such as `ubuntu`), probes candidate admin users (`SSH_USER` -> non-root `INITIAL_USER` -> `TARGET_ADMIN_USER`), skips `INITIAL_PASSWORD` prompts, and auto-detects `sudo -n` vs `sudo_password`.

### Practical `*.conf` Configuration Examples

#### Scenario 1A: Production with `sudo` Password Prompt — Fresh `root`-only VPS (`ALLOW_PASSWORDLESS_SUDO="false"`)
Generate a SHA-512 password hash for the new `TARGET_ADMIN_USER` (`openssl passwd -6`) and wrap it in single quotes:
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
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="web01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="app.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Initial run**: Connects as `root@203.0.113.10:22`, creates `secadmin` with the hashed password and SSH key, disables root login, moves SSH to `2222`.
- **Repeat CD runs (same `.conf`)**: `deploy.sh` detects port `22` is closed and `2222` is open, automatically switches to `secadmin@203.0.113.10:2222` with `key` auth (never prompts for `INITIAL_PASSWORD`), and prompts once securely for `secadmin`'s `sudo` password (or reads `SUDO_PASSWORD`).

#### Scenario 1B: Production with `sudo` Password Prompt — Existing Non-Root User (`ubuntu`, `ALLOW_PASSWORDLESS_SUDO="false"`)
```bash
EXECUTION_MODE="remote"
SERVER_IP="203.0.113.10"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="ubuntu"
INITIAL_AUTH_METHOD="password"
INITIAL_SSH_KEY_PATH=""
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="sudo_password"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="false"
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="web01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="app.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Initial run**: Connects as `ubuntu@203.0.113.10:22` (`password` auth), retains `ubuntu` as `TARGET_ADMIN_USER`, installs the SSH key, and hardens SSH on port `2222`.
- **Repeat CD runs (same `.conf`)**: `deploy.sh` automatically switches `INITIAL_AUTH_METHOD="key"` even though `INITIAL_USER="ubuntu"` is non-root, connects as `ubuntu@203.0.113.10:2222` via key, and prompts once for `ubuntu`'s `sudo` password.

#### Scenario 2: Unattended / Automated CD without `sudo` Password Prompt (`ALLOW_PASSWORDLESS_SUDO="true"`)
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
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="cd01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="cd.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Initial & repeat CD runs (same `.conf`)**: Zero interactive prompts. Initial run connects via key on port `22`; repeat CD runs automatically detect port `2222`, verify `sudo -n true` (`sudo_nopasswd`), and execute non-interactively.

#### Scenario 3: Co-located Container / Docker / Supabase Stack Hosting Profile (`--colocated`)
Full rationale, anti-lockout permutations, and verification commands are documented in [docs/COLOCATED_CONTAINERS.md](docs/COLOCATED_CONTAINERS.md) ([Русский](docs/COLOCATED_CONTAINERS_RU.md)).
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
ALLOW_PASSWORDLESS_SUDO="true"          # Or "false" with TARGET_ADMIN_PASSWORD_HASH / existing passworded INITIAL_USER
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="local"        # Permits ssh -L for 127.0.0.1 gateways (e.g. MCP_MODE="ssh-tunnel"); keeps GatewayPorts=no & PermitTunnel=no
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"               # Keeps host nginx.service disabled so ports 80/443 stay free for container Nginx/Traefik; UFW allows 80/tcp & 443/tcp
ENABLE_IP_FORWARDING="true"             # Keeps net.ipv4.ip_forward=1 in /etc/sysctl.d/99-zz-hardening.conf (sorts after 99-supabase-stack.conf)
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
```
- **Why these four settings matter together**:
  - `SSH_ALLOW_TCP_FORWARDING="local"` lets operators tunnel (`ssh -L`) to loopback-only gateways such as Supabase Studio MCP (`MCP_MODE="ssh-tunnel"` on `127.0.0.1`) while preserving `GatewayPorts no` and `PermitTunnel no` in `/etc/ssh/sshd_config.d/00-hardening.conf`.
  - `ENABLE_IP_FORWARDING="true"` ensures Docker bridge networking and `DOCKER-USER` perimeter isolation remain functional after `systemd-sysctl` reloads or reboots (`99-zz-hardening.conf` sorts **after** `/etc/sysctl.d/99-supabase-stack.conf` and would reset `ip_forward` to `0` if left `"false"`).
  - `ENABLE_HOST_NGINX="false"` keeps ports `80`/`443` free for containerized edge proxies (such as Supabase Stack's Nginx container) with host-neutral port-conflict protection while UFW opens `80/tcp` and `443/tcp`, `FAIL2BAN_ENABLE_NGINX_JAILS="auto"` disables unused host Nginx jails, and `lib/verify.sh` reports `0` failures.
  - `ALLOW_PASSWORDLESS_SUDO` / `TARGET_ADMIN_PASSWORD_HASH`: on fresh hosts where `TARGET_ADMIN_USER` is created with an empty password hash (`L`/`LK`/`NP`), `ensure_sudo_anti_lockout()` aborts if `ALLOW_PASSWORDLESS_SUDO="false"`. For unattended automation, either set `ALLOW_PASSWORDLESS_SUDO="true"` (with SSH key auth only), supply `TARGET_ADMIN_PASSWORD_HASH`, or reuse a password-bearing `INITIAL_USER`.

### Scenario A: Remote Deployment, Repeat CD & Live Verification (`deploy.sh`, `run-cd-deploy.sh`, `verify-live-server.sh`)
```bash
# 1. Initial provisioning OR repeat idempotent CD run (same *.conf file, zero edits)
./deploy.sh --config config/server.conf

# 2. Non-destructive live-server verification (external SSH/forwarding probes + on-host --verify)
make verify-live CD_CONFIG=config/server.conf
make verify-live-dry-run CD_CONFIG=config/server.conf

# 3. Dry-run validation (locally validates config, or with --local previews setup.sh)
./deploy.sh --config config/server.conf --local --dry-run

# 4. Run 12-domain automated verification suite remotely (auto-detects port 2222 + key auth)
./deploy.sh --config config/server.conf --verify

# 5. Re-run a single hardening phase remotely (e.g., Phase 2 OpenSSH or Phase 5 Nginx/DoH)
./deploy.sh --config config/server.conf --phase 2

# 6. Clear stale ~/.ssh/known_hosts entries after VPS OS reinstall before connecting
./deploy.sh --config config/server.conf --reset-host-keys

# 7. Restore remote server from an atomic backup snapshot
./deploy.sh --config config/server.conf --rollback /var/backups/hardening-20261202-120000.123

# 8. Server-agnostic Continuous Delivery orchestrator (enforces Main Branch Gatekeeper)
.agents/scripts/run-cd-deploy.sh --config config/server.conf --dry-run
.agents/scripts/run-cd-deploy.sh --config config/server.conf
.agents/scripts/run-cd-deploy.sh --config config/server.conf --verify-only
CD_CONFIG=config/server.conf .agents/scripts/run-cd-deploy.sh --reset-host-keys
```

### Scenario B: Local Server Execution (`setup.sh`)
Execute directly on the target machine with root privileges:

```bash
# Full automated provisioning and hardening
sudo ./setup.sh --config config/server.conf

# Dry-run simulation (validates configuration and templates without modifying system)
sudo ./setup.sh --config config/server.conf --dry-run

# Run automated verification suite only
sudo ./setup.sh --config config/server.conf --verify

# Execute single phase (e.g. Phase 2 SSH only)
sudo ./setup.sh --config config/server.conf --phase 2

# Restore from atomic backup
sudo ./setup.sh --rollback /var/backups/hardening-20261202-120000.123

# Show command help
./setup.sh --help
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

Every modification to system files (`/etc/ssh/`, `/etc/nginx/`, `/etc/ufw/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/audit/`, `/etc/dnscrypt-proxy/`, `/etc/hosts`, `/etc/fstab`, etc.) automatically generates an atomic backup snapshot before changes occur.

- Backups are stored in: `/var/backups/hardening-<YYYYMMDD-HHMMSS.NNN>/` (timestamp includes 3-digit millisecond resolution).
- Existing UFW state (`/etc/ufw/ufw.conf`, `user.rules`, `user6.rules`) is snapshotted before `ufw --force reset`.
- Full file hierarchy, permissions, and ownership are preserved via directory-independent atomic tree replication.
- Each run maintains an audit trail in `manifest.log` with millisecond-accurate timestamps: pre-existing files record their `SHA-256` digest, while newly created paths are recorded once with a `NEW` marker so rollback cleanly removes them (refusing to delete directories).
- `restore_backup()` verifies every regular file's `SHA-256` digest before overwriting, validates absolute paths without `..` traversal segments, runs `sshd -t` / `nginx -t` preflight checks, and selectively reloads/restarts only affected subsystems (`ssh`, `nginx`, `ufw`, `sysctl`, `fail2ban`, `auditd`, `systemd-journald`, `dnscrypt-proxy`, `systemd-resolved`, `NetworkManager`, `restic-backup.timer`, `apport`).
- Repeated `backup_config_file()` calls for the same path within a single run preserve the initial pre-run snapshot (avoiding overwrites and dangling-symlink `cp` errors on files like `/etc/resolv.conf`).
- Remote deployment (`deploy.sh`) strips `INITIAL_PASSWORD` and `SUDO_PASSWORD` from the bundled `config/server.conf`, escapes embedded `TARGET_ADMIN_SSH_PUBKEY` / `TARGET_ADMIN_USER` values, and stages artifacts in an atomic `mktemp -d /tmp/hardening.XXXXXX` directory cleaned up on exit.

### Performing a Rollback:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN
```

---

## 7. Automated Verification Suite (`lib/verify.sh`)

Post-hardening compliance is automatically validated across 12 critical security domains (`lib/verify.sh`, `lib/verify_network.sh`, `lib/verify_system.sh`) using strict `PASS` / `WARN` / `FAIL` statuses (returning `EXIT_ERR_SECURITY` whenever any mandatory check reports `FAIL`):
1. **Listening Ports**: Confirms `PORT_SSH_DEFAULT` (22) is closed and only HTTP (80), HTTPS (443), and `TARGET_SSH_PORT` are active.
2. **OpenSSH Configuration**: Verifies the full effective `sshd -T` matrix (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, `Port`, `AllowUsers`, `AllowTcpForwarding`, `GatewayPorts no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTunnel no`, `LogLevel VERBOSE`, and modern Kex/Ciphers/MACs via `00-hardening.conf`).
3. **Host Firewall & APT Protection**: Verifies UFW `Status: active`, `Default: deny (incoming)`, absence of legacy port `22`, presence of `80/tcp`, `443/tcp`, and `${TARGET_SSH_PORT}/tcp`, `/etc/apt/preferences.d/99-hardening-firewall` (`PROTECT_UFW_APT_PIN`), and absence of `iptables-persistent` / `netfilter-persistent` (isolated `--phase 3` re-runs automatically preserve Phase 5 DoH port-53 egress rules when active).
4. **Outgoing DoH & Egress Block**: Verifies that local DoH (`dig @127.0.0.1 example.com`) succeeds while external plaintext queries (`dig @8.8.8.8` over both UDP and TCP `+tcp`) are dropped on WAN.
5. **Kernel Parameters & Core Dumps**: Confirms `tcp_syncookies`, `fs.suid_dumpable == 0` with `apport.service` inactive/masked/absent, `kernel.kptr_restrict == 2`, `kernel.dmesg_restrict == 1`, `kernel.yama.ptrace_scope >= 2`, `kernel.unprivileged_bpf_disabled == 1`, `fs.protected_fifos == 2`, `fs.protected_regular == 2`, and `bbr`.
6. **MAC Security**: Confirms AppArmor enabled/enforcing status and `/dev/shm` mount flags (`nodev,nosuid,noexec`).
7. **Nginx Reverse Proxy**: Validates `nginx -t`, worker sandboxing, Host-header protection, and modern ECDHE TLS (or verifies `nginx.service` remains disabled when `ENABLE_HOST_NGINX="false"`, reporting `WARN` on host-Nginx checks so container-proxy hosts pass with 0 failures).
8. **Fail2ban**: Validates `fail2ban.service`, `sshd` jail, active `banaction` backend consistency (`ufw` / `nftables-multiport` / `iptables-multiport`), recent logs/journal clean of action execution errors, and conditional Nginx jail state matching `ENABLE_HOST_NGINX` / `FAIL2BAN_ENABLE_NGINX_JAILS`.
9. **Audit Subsystem**: Validates `auditctl` rules for identity and configuration tracking.
10. **Backup & Restic Readiness**: Confirms snapshot `manifest.log` integrity and Restic credentials/timer readiness (defers timer with clear setup guidance if `/etc/restic/password` is unconfigured; supports `RESTIC_FAILURE_WEBHOOK_URL` alerts).
11. **Identity, Access Management (IAM) & Hostname**: Validates administrator account existence, group membership, sudoers drop-in (`ALLOW_PASSWORDLESS_SUDO`), authorized SSH keys, root baseline security (`umask 027`), `hostname -f == TARGET_HOSTNAME` with no concatenated IP tokens, and clean `127.0.1.1` `/etc/hosts` mapping.
12. **Lynis Compliance Audit**: Automated quick security assessment using secure `mktemp` temporary files.

For operator-side external verification safe against Fail2ban lockouts, run `make verify-live CD_CONFIG=<path/to/server.conf>` (`.agents/scripts/verify-live-server.sh`), which probes port 22 closure, `TARGET_SSH_PORT` banner, `root` rejection, admin key auth, functional `ssh -L` / `ssh -R` forwarding policy, and executes `./deploy.sh --config <path> --verify`.

---

## 8. Verified Test Matrix (Ubuntu 24.04 & 26.04 LTS VMware & Docker Targets)

| Target ID | VMware Clone Node | Target OS | SSH Mechanism | Firewall & MAC | Verification Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `clone-test-u2404ser64b` | Ubuntu 24.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E (standalone & `--colocated`) |
| `ubuntu-26.04` | `clone-test-u2604ser64b` | Ubuntu 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E (standalone & `--colocated`) |
| **CD Target** | Any `*.conf` server (VPS / bare-metal / VM) or `clone-dev-u2604ser64b` | Ubuntu 24.04 / 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Post-release Content Delivery (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`) |

> [!NOTE]
> Local VMware connection parameters and clone credentials live strictly in git-ignored `config/vmware-lab.conf` (copy from `config/vmware-lab.conf.example`). `.agents/scripts/run-vmware-matrix.sh` runs strictly one clean `clone-*` VM at a time and blocks any operation against `test-*` golden templates. For server-agnostic Continuous Delivery to any VPS, bare-metal host, cloud VM, or local VM, use `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (`make cd CD_CONFIG=<path/to/server.conf>`).

---

## 9. Continuous Integration, DevSecOps & Developer Experience

The repository enforces a fail-fast staged CI/CD pipeline (`.github/workflows/ci.yml`), supply-chain release integrity (`.github/workflows/release.yml`), and opt-in Staging VPS verification (`.github/workflows/staging-verify.yml`):

1. **Stage 1 — Fast Lint & Security Audits**:
   - **Bash Syntax & Style**: `bash -n`, `shfmt` Google Shell Style check (`.agents/scripts/format-code.sh --check`), and `shellcheck -x -e SC1090,SC1091` across all scripts, `*.sh.template` files, hooks, and `tests/*.sh`.
   - **Inline Python SAST**: `.agents/scripts/audit-inline-python.sh` extracts inline `python3` heredoc and `-c` blocks and runs `ast.parse` plus `ruff check` (`E,F,B,S`).
   - **YAML & Workflow Validation**: `yamllint` (`.yamllint.yml`) and `actionlint` across `.github/workflows/`.
   - **Secret & Invariant Audits**: Gitleaks credential scan (`.agents/scripts/audit-secrets.sh` runs both `dir` and `git` history scans in default `full` mode), Zero Magic Numbers (`.agents/scripts/audit-magic-numbers.sh`), Documentation Sync (`.agents/scripts/audit-doc-sync.sh`), and GitHub Readiness (`.agents/scripts/audit-github.sh`).
2. **Stage 2 — Unit Tests, Coverage & Security Scan**:
   - **Automated Test Suite**: All test modules pass cleanly (`tests/run_tests.sh`, asserting zero `readonly variable` errors), with `kcov` line coverage uploaded as a CI artifact and gated at `>= 60%` overall (`.agents/scripts/run-coverage.sh --min-coverage 60`) plus per-module floors for `lib/common.sh`, `lib/phase1_iam.sh`, `lib/phase2_ssh.sh`, `lib/phase3_perimeter.sh`, `lib/phase4_kernel.sh`, and `lib/phase6_audit.sh`.
   - **Trivy SBOM & Secondary Secret Scan**: Builds the allowlisted bundle via `.agents/scripts/build-release-bundle.sh`, generates/enriches the CycloneDX SBOM (`components >= 1`), scans it via `trivy sbom --severity CRITICAL,HIGH` (fail-closed SARIF gate), and runs `trivy fs --scanners secret` as a secondary secret scan. Both Trivy and CodeQL run scan jobs with read-only permissions and delegate SARIF upload (`security-events: write`) to gated downstream jobs (`upload-trivy-sarif`, `upload-codeql-sarif`). Upstream `dnscrypt-proxy` security advisories and non-Dependabot pins are monitored weekly via `.github/workflows/upstream-pins-check.yml`.
3. **Stage 3 — Ubuntu LTS Docker Matrix & Sequential VMware Gatekeeper**:
   - **PR -> `develop`**: Dry-run (`setup.sh --dry-run`, `deploy.sh --local --dry-run`) and unit test execution across both Ubuntu LTS container images (`ubuntu:24.04`, `ubuntu:26.04`).
   - **PR `develop -> main`**: Sequential E2E verification across clean Ubuntu LTS VMware clones (`.agents/scripts/run-vmware-matrix.sh`), cleared by `.agents/scripts/gatekeeper-main.sh --branch main`.

### Local Prerequisites & DevSecOps Tooling Installation

All **10** tools below are mandatory for running `make doctor` and `make check` (fail-closed: missing any required CLI tool aborts with a non-zero exit code). Never pipe remote scripts into a shell (`curl | sh`); verify SHA-256 checksums for all release tarballs/binaries.

| # | Tool | Purpose | Ubuntu 24.04 / 26.04 LTS Installation | Verification Command |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `shellcheck` | Static analysis of Bash scripts & `*.sh.template` | `sudo apt-get install -y --no-install-recommends shellcheck` (directives kept compatible with Ubuntu 24.04 CI `shellcheck`) | `shellcheck --version` |
| 2 | `shfmt` | Google Shell Style formatting & checks | `apt` (`3.8.0` on Ubuntu 24.04 CI) or official GitHub release binary verified via SHA-256 into `${HOME}/.local/bin` (kept compatible with both `3.8.0` and `3.15+`) | `shfmt --version` |
| 3 | `actionlint` | GitHub Actions workflow validation | Official GitHub release tarball verified via SHA-256 into `${HOME}/.local/bin` | `actionlint -version` |
| 4 | `yamllint` | YAML linting enforcing `.yamllint.yml` | `sudo apt-get install -y --no-install-recommends yamllint` | `yamllint --version` |
| 5 | `ruff` | Inline Python SAST (`E,F,B,S`) via `audit-inline-python.sh` | Official GitHub release tarball verified via SHA-256 into `${HOME}/.local/bin` | `ruff --version` |
| 6 | `gitleaks` | Secret & credential scanning (`.gitleaks.toml`) | Official GitHub release tarball verified via SHA-256 into `${HOME}/.local/bin` | `gitleaks version` |
| 7 | `kcov` | Bash line coverage reporting | `sudo apt-get install -y --no-install-recommends kcov` (or pinned `kcov/kcov` container via `.agents/scripts/run-coverage.sh`) | `kcov --version` |
| 8 | `trivy` | SBOM vulnerability & secondary secret scanning | Official Aqua Security signed APT repository or SHA-256-verified release tarball into `${HOME}/.local/bin` | `trivy --version` |
| 9 | `docker` | Tier-1 `ubuntu:24.04` / `26.04` smoke & unit matrix | Official Docker Engine signed APT repository (add operator to `docker` group) | `docker --version && docker info` |
| 10 | `gh` | GitHub CLI (PRs, bootstrap, read-only audits) | Official GitHub CLI signed APT repository; isolate auth per Rule 09 (`GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"`) | `gh --version && GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server" gh auth status` |

- **Non-Ubuntu workstations:**
  - **macOS:** Homebrew (`brew install shellcheck shfmt actionlint yamllint gitleaks trivy gh`), Docker Desktop or OrbStack, and `kcov` via Homebrew or the pinned Docker fallback.
  - **WSL2:** Follow the Ubuntu 24.04/26.04 steps inside the WSL2 distro and enable Docker Desktop WSL2 integration (or native Docker Engine inside WSL2).
- **Rule 09 (`gh` isolation):** Non-interactive shells must set `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server"` (unless `GH_CONFIG_DIR` or `GH_TOKEN` is already set). Never log into global `~/.config/gh` and never inspect/print `hosts.yml` or `gh auth token`.
- **Preflight check:** Run `make doctor` (or `.agents/scripts/dev-workflow.sh doctor`) before opening PRs.

### Local Developer Experience & Automated Workflow (`Makefile` & `dev-workflow.sh`)

| Command / Script | Purpose & Key Flags |
| :--- | :--- |
| `make worktree-new BRANCH=feat/<name>` | `.agents/scripts/dev-workflow.sh worktree-new --branch feat/<name> [--path <dir>] [--dry-run]` — fetches `origin/develop`, creates worktree/branch, installs Git hooks. |
| `make check` | `.agents/scripts/dev-workflow.sh check [--fix] [--dry-run]` — runs `bash -n`, `shellcheck`, `shfmt`, YAML lint, `tests/run_tests.sh`, `audit-*`, `sync-docs.sh --check`, and `audit-secrets.sh`. |
| `make pr-develop` | `.agents/scripts/dev-workflow.sh pr-develop [--auto-squash] [--dry-run]` — rebases onto `origin/develop`, runs `check`, pushes, and opens/updates PR -> `develop`. |
| `make worktree-prune` | `.agents/scripts/worktree-cleanup.sh --prune [--fetch] [--dry-run]` — safely removes merged clean worktrees and deletes local feature branches. |
| `make release-pr BUMP=<type>` | `.agents/scripts/dev-workflow.sh release-pr --bump <patch\|minor\|major> [--snapshot-revert] [--reuse-valid-matrix] [--dry-run]` — runs `check`, Docker + VMware matrix, creates `chore/release-v<NEW_VER>` from `origin/develop` (fail-closed on collision), commits matrix state + SemVer bump, and opens PR `chore/release-v<NEW_VER> -> develop`. |
| `make promote-main` | `.agents/scripts/dev-workflow.sh promote-main [--dry-run]` — validates clean `develop`, `VERSION`, `CHANGELOG.md`, and `gatekeeper-main.sh --branch main --commit HEAD` (no VM/Docker rebuilds), and opens/updates Release PR `develop -> main` (stops for human Merge Commit). |
| `.agents/scripts/run-docker-matrix.sh` | `[--target ubuntu-24.04\|ubuntu-26.04\|all] [--profiles all\|id1,id2] [--profiles-manifest <path>] [--record\|--no-record] [--dry-run]` — runs Ubuntu 24.04 & 26.04 × 4-profile container smoke & unit tests. |
| `.agents/scripts/run-vmware-matrix.sh` | `[--reclone\|--snapshot-revert\|--no-reset] [--target <os\|all>] [--profiles all\|id1,id2] [--profile <id>] [--export-profiles] [--cd] [--verify-only] [--verify-reboot\|--no-verify-reboot] [--verify-live\|--no-verify-live] [--colocated] [--dry-run]` — sequential 1-VM-at-a-time VMware E2E matrix (2 OS × 4 profiles = 8 runs, clean-baseline revert before each profile, reboot & live probes enabled by default) or CD deployment. |
| `.agents/scripts/generate-profile-confs.sh` | `[--config <vmware-lab.conf>] [--output-dir <dir>] [--target <os\|all>] [--profiles all\|id1,id2] [--force] [--dry-run]` (or `make export-profiles`) — exports git-ignored `0600` local `config/profiles/*.conf` files from `.agents/knowledge/matrix-profiles.json`. |
| `.agents/scripts/verify-live-server.sh` | `--config <path> [--dry-run]` (or `make verify-live CD_CONFIG=<path>`) — non-destructive external SSH/forwarding probes + on-host `deploy.sh --verify`. |
| `.agents/scripts/gatekeeper-main.sh` | `[--branch main] [--commit <sha>] [--repo-root <dir>] [--profiles-manifest <path>] [--summary]` — enforces schema v2 (`8/8 docker_smoke` + `8/8 real_host_e2e` with `verify_reboot=true` & `verify_live=true`) plus detached GPG attestation signature (`os-matrix-state.json.asc`) for active `code_tree_hash`. |
| `.agents/scripts/sign-matrix-state.sh` | `--signing-key <MATRIX_SUB_FPR!> [--commit <sha>]` — operator-only utility (blocked in CI/GitHub Actions) creating `.agents/knowledge/os-matrix-state.json.asc` after fail-closed `8/8` verification. |
| `.agents/scripts/audit-inline-python.sh` | `[--path <dir>]` (or `make lint-python`) — extracts inline `python3` heredoc and `-c` blocks and enforces `ast.parse` + `ruff check` (`E,F,B,S`). |
| `.agents/scripts/check-upstream-pins.sh` | `[--format text\|markdown] [--strict]` (or `make check-pins`) — audits non-Dependabot pins (`ACTIONLINT_*`, `RUFF_*`, `DNSCRYPT_*`, published security advisories, container `@sha256:` digests). |
| `.agents/scripts/release-version.sh` | `[--bump <patch\|minor\|major>] [--set <X.Y.Z>] [--print-next <patch\|minor\|major>] [--tag] [--current]` — bumps `VERSION` & Conventional Commits `CHANGELOG.md` (highest SemVer tag baseline) on `chore/release-v*`/`develop`; tags on `main`. |
| `.agents/scripts/sync-docs.sh` | `[--check\|--sync\|--dump]` — syncs and verifies English (`README.md`) & Russian (`README_RU.md`) parameter tables via `server-conf-descriptions-ru.json`. |
| `.agents/scripts/run-cd-deploy.sh` | `--config <path> [--dry-run] [--verify-only] [--reset-host-keys]` (or `CD_CONFIG=<path>`) — server-agnostic CD runner (break-glass override requires `--skip-gatekeeper --break-glass-confirm I-ACCEPT-UNVERIFIED-CD`). |

- Install Git hooks via `make hooks` (`.agents/hooks/install-git-hooks.sh`) or use `.pre-commit-config.yaml` (`pre-commit install`).
- Preview declarative GitHub Rulesets, Environments (`release`, `staging`), security controls, and immutable releases via `make github-bootstrap` (`governance/apply-governance.sh`; pass `--apply` to mutate GitHub, `--prune-env-policies` to remove unexpected deployment branch/tag policies, and optional `--reviewer-ids <id>` in `--mode solo` for custom `--owner`). All toggles (`private-vulnerability-reporting`, `immutable-releases`, `actions/permissions`, active rulesets, `release`, `staging`) are read-back verified fail-closed under `--apply`. Upload `staging` Environment secrets/variables separately via `.agents/scripts/bootstrap-github.sh` (classic branch protection is disabled by default in favor of Rulesets).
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
        PR2 --> GATE["Main Branch Gatekeeper<br/>• gatekeeper-main.sh (8/8 Docker + 8/8 VMware)<br/>• code_tree_hash + GPG signature verified"]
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
- **`main` Branch (Production Line)**: Canonical, immutable source of truth. Direct commits and force-pushes are strictly prohibited. Promotions enter via **Merge Commit** PR from `develop` and require `8/8 docker_smoke` + `8/8 real_host_e2e` PASS (2 OS × 4 profiles, reboot + live) plus verified GPG matrix attestation via `.agents/scripts/gatekeeper-main.sh`.
- **Branch Protection Governance (`governance/apply-governance.sh` & `governance/*.json`)**: Enforces declarative GitHub Repository Rulesets (`protect-main`, `protect-develop`, `protect-release-tags`) with `bypass_actors: []`, `required_signatures`, strict status checks (including `Dependency Review` and `CodeQL (actions)`), merge-method restrictions (`squash` for `develop`, `merge` for `main`), `immutable-releases`, `release` Environment with a **15-minute `wait_timer`** cancellation window before artifact publication, `staging` Environment, and ready-to-enable `--mode team` profiles (`ruleset-*.team.json`, `environment-staging.team.json`). Legacy `.agents/scripts/configure-branch-protection.sh` (classic branch protection) is deprecated and only invoked via `.agents/scripts/bootstrap-github.sh --legacy-classic-protection`. Non-Dependabot pins (`ACTIONLINT_*`, `RUFF_*`, `DNSCRYPT_*`, and container `@sha256:` digests) are monitored weekly by `.github/workflows/upstream-pins-check.yml`.

### Semantic Versioning & GitHub Releases
- Adheres strictly to **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Automated version bumps via `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Automated release workflow (`.github/workflows/release.yml`) triggered on tag `v*.*.*`: validates strict SemVer format before `git fetch --force`, verifies `VERSION` parity, verifies the tag's GPG signature (`VALIDSIG` count == 1) strictly against `origin/main:.github/release-gpg-pubkey.asc` inside an isolated temporary `GNUPGHOME`, executes the fail-closed upstream `dnscrypt-proxy` `security-advisories` check in the read-only `verify-release-eligibility` job (never passing the write-privileged token to the composite action), executes `gatekeeper-main.sh` from a detached `origin/main` worktree, delegates bundle creation, reproducible CycloneDX SBOM enrichment, SHA-256-verified `dnscrypt-proxy` binary vulnerability scanning, and `trivy sbom` pre-publish checks to `.github/actions/build-and-scan-sbom` (`run-advisory-check: "false"`), waits for the 15-minute `environment: release` window, computes `SHA256SUMS`, attests both **SLSA build provenance** and **typed CycloneDX SBOM** (`actions/attest`, public repos), and publishes the immutable GitHub Release.
  Verify released artifacts locally (official [Artifact Attestations docs](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)):
  ```bash
  git verify-tag v<VER>
  sha256sum -c SHA256SUMS
  gh attestation verify linux-hardening-setup-<VER>.tar.gz -R winvai-group/my-server
  gh attestation verify linux-hardening-setup-<VER>.tar.gz -R winvai-group/my-server --predicate-type https://cyclonedx.org/bom
  ```
- **Solo Maintainer Security Model (GitHub Free Public):** This repository intentionally operates as a solo-maintainer project on a personal GitHub Free account (team/organization profiles in `governance/*.team.json` remain inactive reserves). Compensating controls include hardware-backed 2FA/passkeys, an air-gapped offline `[C]` root GPG key with separate annual `[S]` subkeys (`RELEASE_SUB_FPR`, `MATRIX_SUB_FPR`), `self-hosted` runner prohibition, `sha_pinning_required: true`, and `immutable-releases`.
- Server-agnostic CD runner (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`, or `make cd CD_CONFIG=<path>`), sequential VMware E2E & optional VMware lab CD (`.agents/scripts/run-vmware-matrix.sh`), plus optional manual Staging VPS verification (`.github/workflows/staging-verify.yml`, `workflow_dispatch` only — strictly enforces dedicated non-root `STAGING_SSH_USER`, `STAGING_SSH_PRIVATE_KEY`, `STAGING_INITIAL_AUTH_METHOD=key`, and `STAGING_PRIVILEGE_ESCALATION=sudo_nopasswd`; password secrets are prohibited fail-closed; not required when no external cloud Staging VPS is provisioned).

### Standard Operating Procedures (SOP)
- **SOP-1: Worktree Feature Delivery**: `make worktree-new BRANCH=feat/<name>` -> implement -> `make check` -> `make pr-develop` (Squash & Merge, auto-delete branch) -> `make worktree-prune`.
- **SOP-2: Release Promotion & CD**: `make release-pr BUMP=<type>` (runs `check`, Ubuntu LTS Docker + sequential VMware E2E, branches `chore/release-v<NEW_VER>`, bumps `VERSION`/`CHANGELOG.md`, opens PR `chore/release-v<NEW_VER> -> develop`) -> Squash & Merge into `develop` -> `make promote-main` (verifies `VERSION`/`CHANGELOG.md` + Gatekeeper with zero VM rebuilds, opens Release PR `develop -> main`) -> human Merge Commit -> `release-version.sh --tag` on `main` -> CD deploy to any target server (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` or `make cd CD_CONFIG=<path>`; optional VMware lab CD: `run-vmware-matrix.sh --cd`).
- **SOP-3: Production Hotfix**: Branch `hotfix/*` from `main` -> fix & verify Docker + VMware -> bump patch -> PR into `main` (Merge Commit) & tag -> backport PR to `develop`.
