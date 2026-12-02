# Linux Distribution Nuances & Hardening Quirks Knowledge Base

This document serves as persistent operational memory for AI agents and human engineers.
It records verified quirks, edge cases, package differences, and fixes discovered during
testing across supported Ubuntu LTS operating systems (`ubuntu-24.04`, `ubuntu-26.04`).

---

### [ubuntu-24.04] OpenSSH Socket Activation (`ssh.socket`)
- **Recorded**: 2026-11-20
- **Observed Nuance**: Ubuntu 24.04 LTS and Ubuntu 26.04 LTS utilize systemd socket activation for OpenSSH (`ssh.socket`) rather than a standalone `ssh.service` daemon. Modifying `/etc/ssh/sshd_config.d/00-hardening.conf` without updating or restarting `ssh.socket` results in SSH remaining bound to port 22 or failing to bind to `TARGET_SSH_PORT`.
- **Applied Remediation**: Dynamically detect `systemctl is-active ssh.socket`. When custom `TARGET_SSH_PORT` is deployed, execute `systemctl daemon-reload && systemctl restart ssh.socket`. Verify with `ss -tulpn` that port 22 is closed and `TARGET_SSH_PORT` is active.

---

### [ubuntu-24.04] Missing rsyslog in Minimal Cloud Images
- **Recorded**: 2026-11-20
- **Observed Nuance**: Minimal Ubuntu 24.04 LTS and 26.04 LTS cloud images do not install `rsyslog` by default. Fail2ban fails to start if configured with traditional file backend (`/var/log/auth.log`).
- **Applied Remediation**: Install `python3-systemd` package and configure `backend = systemd` in `/etc/fail2ban/jail.local` so fail2ban monitors `journald` directly without requiring rsyslog.

---

### [ubuntu-24.04] Missing privilege separation directory `/run/sshd` during `sshd` syntax validation
- **Recorded**: 2026-11-22 18:27:20 UTC
- **Observed Nuance**: Under Ubuntu 24.04 LTS with systemd socket activation, `/run/sshd` is not pre-created until `ssh.service` starts. Calling `sshd -t` fails with `Missing privilege separation directory: /run/sshd`.
- **Applied Remediation**: Ensure `/run/sshd` exists with directory permissions (`PERM_CONFIG_DIR=755`) prior to invoking `sshd -t`.

---

### [ubuntu-24.04] OpenSSH Client Keepalive Drops During Heavy APT Upgrades
- **Recorded**: 2026-11-22 17:14:55 UTC
- **Observed Nuance**: On single-vCPU cloud VPS instances, extensive APT upgrade transactions can cause high disk I/O and CPU contention, delaying SSH keepalive responses and causing premature client disconnects under standard `ServerAliveInterval`/`ServerAliveCountMax`.
- **Applied Remediation**: Set `SSH_CLIENT_KEEPALIVE_INTERVAL_SEC=30`, `SSH_CLIENT_KEEPALIVE_COUNT_MAX=20`, and `SSH_CONTROL_PERSIST_SEC="300s"` in `lib/constants.sh` for `deploy.sh`.

---

### [ubuntu-26.04] APT lock contention during Phase 1 NTP package installation (`unattended-upgrades` / `apt-daily` lock-frontend collision)
- **Recorded**: 2026-11-23 07:34:00 UTC
- **Observed Nuance**: Enabling `unattended-upgrades` with `--now` during Phase 1 or starting setup while `apt-daily` timers run causes background `apt-get` processes (e.g. PID holding `/var/lib/dpkg/lock-frontend`) to collide with subsequent package installations (e.g. `chrony` during NTP setup), terminating with `E: Could not get lock /var/lib/dpkg/lock-frontend`.
- **Applied Remediation**: Temporarily stop `unattended-upgrades.service`, `apt-daily.service`, `apt-daily.timer`, and `apt-daily-upgrade.timer` during setup; enable `unattended-upgrades.service` without `--now` in Phase 1 (starting it at the end of Phase 6); add `wait_for_apt_lock` in `lib/common.sh`; and append `-o DPkg::Lock::Timeout=60` to all `apt-get` invocations.

---

### [ubuntu-24.04] Nginx 1.24 vs Ubuntu 26.04 Nginx 1.28 HTTP/2 Directive Compatibility
- **Recorded**: 2026-12-01
- **Observed Nuance**: Ubuntu 24.04 LTS ships Nginx `1.24.0`, where standalone `http2 on;` fails `nginx -t` with `unknown directive "http2"` (introduced in Nginx 1.25.1). Conversely, Ubuntu 26.04 LTS ships Nginx `1.28.3`, where `listen ... ssl http2;` emits a deprecation warning.
- **Applied Remediation**: Implemented `nginx_supports_http2_directive` in `lib/phase5_nginx.sh` to emit `http2 on;` on Nginx >= 1.25.1 (Ubuntu 26.04) and `listen ... ssl http2;` on Nginx < 1.25.1 (Ubuntu 24.04).

---

### [ubuntu-24.04] WSL2 / Windows NAT Transparent TCP Proxy Handshake on Closed SSH Ports
- **Recorded**: 2026-12-02
- **Observed Nuance**: From WSL2 control hosts using mirrored/NAT or transparent VPN networking, TCP connection probes (`nc -z`) against offline VMware guest IPs or closed ports (e.g., `2222` before hardening) can receive synthetic TCP SYN/ACK handshakes and then time out waiting for server data, causing `detect_connection_profile()` to misclassify initial provisioning as a repeat hardened run.
- **Applied Remediation**: Updated `probe_tcp_port()` in `lib/deploy_ssh.sh` to verify an actual `SSH-` protocol banner (with `SSH_BANNER_PROBE_TIMEOUT_SEC=3`) via `python3` socket connect + `recv` (or Bash `/dev/tcp` fallback), matching `vmware_ctl.sh`'s `tcp_port_open()` guarantee.
