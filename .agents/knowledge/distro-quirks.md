# Linux Distribution Nuances & Hardening Quirks Knowledge Base

This document serves as persistent operational memory for AI agents and human engineers.
It records verified quirks, edge cases, package differences, and fixes discovered during
testing across supported operating systems.

---

### [ubuntu-24.04] OpenSSH Socket Activation (`ssh.socket`)
- **Recorded**: 2026-11-20
- **Observed Nuance**: Ubuntu 22.10, 24.04 LTS, and 26.04 LTS utilize systemd socket activation for OpenSSH (`ssh.socket`) rather than a standalone `ssh.service` daemon. Modifying `/etc/ssh/sshd_config.d/99-hardening.conf` without updating or restarting `ssh.socket` results in SSH remaining bound to port 22 or failing to bind to `TARGET_SSH_PORT`.
- **Applied Remediation**: Dynamically detect `systemctl is-active ssh.socket`. When custom `TARGET_SSH_PORT` is deployed, execute `systemctl daemon-reload && systemctl restart ssh.socket`. Verify with `ss -tulpn` that port 22 is closed and `TARGET_SSH_PORT` is active.

---

### [debian-12] Missing rsyslog in Minimal Cloud Images
- **Recorded**: 2026-11-20
- **Observed Nuance**: Debian 12 (Bookworm), Debian 13 (Trixie), and Ubuntu 24.04 minimal images do not install `rsyslog` by default. Fail2ban fails to start if configured with traditional file backend (`/var/log/auth.log`).
- **Applied Remediation**: Install `python3-systemd` package and configure `backend = systemd` in `/etc/fail2ban/jail.local` so fail2ban monitors `journald` directly without requiring rsyslog.

---

### [debian-13] Deprecation of `bsdmainutils` Package
- **Recorded**: 2026-11-21
- **Observed Nuance**: In Debian 13 (Trixie), the legacy virtual package `bsdmainutils` has been completely removed from APT repositories, causing base package installation routines to exit with an error.
- **Applied Remediation**: Removed `bsdmainutils` from base package dependencies. Detect `bind9-dnsutils` vs `dnsutils` dynamically for DNS diagnostic utilities (`dig`).

---

### [almalinux-10.2] DNF5 Core Transition & Plugin Names
- **Recorded**: 2026-11-21
- **Observed Nuance**: AlmaLinux 10 and Fedora 41+ use DNF5 as the default package manager. The automatic update package is renamed from `dnf-automatic` to `dnf5-plugin-automatic`, and the corresponding systemd timer unit is `dnf5-automatic.timer` instead of `dnf-automatic-install.timer`.
- **Applied Remediation**: Dynamic package manager detection in `lib/detect_os.sh`. When `dnf5` is present, install `dnf5-plugin-automatic` and enable `dnf5-automatic.timer`.

---

### [centos-9-stream] Upstream Mirror Failures & Metalink Resolution
- **Recorded**: 2026-11-21
- **Observed Nuance**: Fresh CentOS Stream 9 installations may experience mirror resolution failure during initial package upgrades due to broken or outdated metalink responses (`mirrors.centos.org`).
- **Applied Remediation**: In `lib/common.sh`, added fallback logic (`fix_centos_stream_mirrors`) that restores valid metalink definitions or switches to direct `mirror.stream.centos.org` baseurls if DNF returns mirror connectivity errors.

---

### [rhel-family] SELinux Mandatory Access Control for Custom Ports
- **Recorded**: 2026-11-20
- **Observed Nuance**: On RHEL, AlmaLinux, CentOS Stream, and Fedora with SELinux in Enforcing mode, changing the SSH port or running Nginx reverse proxy connections without proper SELinux port labeling causes silent connection rejections.
- **Applied Remediation**: Install `policycoreutils-python-utils` and register `TARGET_SSH_PORT` with `semanage port -a -t ssh_port_t -p tcp "${TARGET_SSH_PORT}"` (or `-m` if already registered). Set `setsebool -P httpd_can_network_connect 1` for Nginx reverse proxying.
---

### [fedora-45] Active firewalld Default Zone 'FedoraServer'
- **Recorded**: 2026-11-22 17:14:47 UTC
- **Observed Nuance**: On Fedora Server editions, the default active firewalld zone is 'FedoraServer' rather than 'public'. Adding port or rich-rules strictly to the 'public' zone leaves the active network interface unfiltered or closed on the custom SSH port.
- **Applied Remediation**: Dynamically query 'firewall-cmd --get-default-zone' and apply custom SSH and web ports to both the active default zone and 'public'.

---

### [centos-9-stream] OpenSSH Client Keepalive Drops During Heavy DNF Upgrades
- **Recorded**: 2026-11-22 17:14:55 UTC
- **Observed Nuance**: On single-vCPU cloud VPS instances, extensive DNF upgrade transactions (800+ packages) can cause high disk I/O and CPU contention, delaying SSH keepalive responses and causing premature client disconnects under standard ServerAliveInterval/CountMax.
- **Applied Remediation**: Increased ServerAliveInterval to 30s and ServerAliveCountMax to 20 with ControlPersist=300s in deploy.sh.

---

### [ubuntu-24.04] Missing privilege separation directory /run/sshd during sshd syntax validation
- **Recorded**: 2026-11-22 18:27:20 UTC
- **Observed Nuance**: Under Ubuntu 24.04 with systemd socket activation, /run/sshd is not pre-created until ssh.service starts. Calling 'sshd -t' fails with 'Missing privilege separation directory: /run/sshd'.
- **Applied Remediation**: Ensure /run/sshd exists with directory permissions (PERM_CONFIG_DIR=755) prior to invoking 'sshd -t'.


---

### [debian-11] Repository 404 Not Found on security.debian.org (EOL Archive Migration)
- **Recorded**: 2026-11-22 19:49:15 UTC
- **Observed Nuance**: Debian 11 (Bullseye) packages have transitioned from security.debian.org to archive.debian.org. Invoking apt-get upgrade against default sources yields 404 Not Found for bullseye-security pool packages.
- **Applied Remediation**: Added fix_debian_archived_mirrors in lib/common.sh to automatically redirect bullseye repositories to archive.debian.org and disable expired Valid-Until checks via Acquire::Check-Valid-Until "false".

---

### [debian-12] OpenSSH Service Severing Remote Sessions & Coreutils cp Bug & dnscrypt-proxy Missing
- **Recorded**: 2026-11-22 20:20:00 UTC
- **Observed Nuance**: In Debian 12 (Bookworm), upgrading openssh-server package invokes invoke-rc.d ssh restart which stops ssh.service and terminates active SSH sessions in its cgroup. Additionally, GNU coreutils 9.1 cp -a --parents /etc/... fails with "cp: 'etc': No such file or directory" when run from any working directory other than root (/). Furthermore, dnscrypt-proxy was dropped from Debian 12 official repositories.
- **Applied Remediation**: Temporarily establish /usr/sbin/policy-rc.d returning 101 during Phase 1 APT upgrades so daemons are not restarted mid-run, replace cp -a --parents with explicit mkdir -p and cp -a in lib/common.sh, and provide automated upstream release download fallback for dnscrypt-proxy in lib/phase5_doh_nginx.sh.

---

### [ubuntu-26.04] APT lock contention during Phase 1 NTP package installation (unattended-upgrades / apt-daily lock-frontend collision)
- **Recorded**: 2026-11-23 07:34:00 UTC
- **Observed Nuance**: Enabling unattended-upgrades with `--now` during Phase 1 or starting setup while apt-daily timers run causes background `apt-get` processes (e.g. PID holding `/var/lib/dpkg/lock-frontend`) to collide with subsequent package installations (e.g. `chrony` during NTP setup), terminating with "E: Could not get lock /var/lib/dpkg/lock-frontend".
- **Applied Remediation**: Temporarily stop `unattended-upgrades.service`, `apt-daily.service`, `apt-daily.timer`, and `apt-daily-upgrade.timer` during setup; enable `unattended-upgrades.service` without `--now` in Phase 1 (starting it at the end of Phase 6); add `wait_for_apt_lock` in `lib/common.sh`; and append `-o DPkg::Lock::Timeout=60` to all `apt-get` invocations.

---

### [ubuntu-24.04] Nginx 1.24 vs Ubuntu 26.04 Nginx 1.28 HTTP/2 Directive Compatibility
- **Recorded**: 2026-12-01
- **Observed Nuance**: Ubuntu 24.04 LTS ships Nginx `1.24.0`, where standalone `http2 on;` fails `nginx -t` with `unknown directive "http2"` (introduced in Nginx 1.25.1). Conversely, Ubuntu 26.04 LTS ships Nginx `1.28.3`, where `listen ... ssl http2;` emits a deprecation warning.
- **Applied Remediation**: Implemented `nginx_supports_http2_directive` in `lib/phase5_nginx.sh` to emit `http2 on;` on Nginx >= 1.25.1 (Ubuntu 26.04) and `listen ... ssl http2;` on Nginx < 1.25.1 (Ubuntu 24.04).
