# Linux Distribution Nuances & Hardening Quirks Knowledge Base

This document serves as persistent operational memory for AI agents and human engineers.
It records verified quirks, edge cases, package differences, and fixes discovered during
testing across supported Ubuntu LTS operating systems (`ubuntu-24.04`, `ubuntu-26.04`).

## Table of Contents
- [[ubuntu-24.04] OpenSSH Socket Activation (`ssh.socket`)](#ubuntu-2404-openssh-socket-activation-sshsocket)
- [[ubuntu-24.04] Missing rsyslog in Minimal Cloud Images](#ubuntu-2404-missing-rsyslog-in-minimal-cloud-images)
- [[ubuntu-24.04] Missing privilege separation directory `/run/sshd` during `sshd` syntax validation](#ubuntu-2404-missing-privilege-separation-directory-runsshd-during-sshd-syntax-validation)
- [[ubuntu-24.04] OpenSSH Client Keepalive Drops During Heavy APT Upgrades](#ubuntu-2404-openssh-client-keepalive-drops-during-heavy-apt-upgrades)
- [[ubuntu-26.04] APT lock contention during Phase 1 NTP package installation](#ubuntu-2604-apt-lock-contention-during-phase-1-ntp-package-installation-unattended-upgrades--apt-daily-lock-frontend-collision)
- [[ubuntu-24.04] Nginx 1.24 vs Ubuntu 26.04 Nginx 1.28 HTTP/2 Directive Compatibility](#ubuntu-2404-nginx-124-vs-ubuntu-2604-nginx-128-http2-directive-compatibility)
- [[control-host] WSL2 / Transparent Proxy / NAT TCP Handshake on Closed SSH Ports](#control-host-wsl2--transparent-proxy--nat-tcp-handshake-on-closed-ssh-ports)
- [[ubuntu-24.04] Apport Service Overriding `fs.suid_dumpable` to `2`](#ubuntu-2404-apport-service-overriding-fssuid_dumpable-to-2)
- [[ubuntu-24.04] `99-protect-links.conf` Overriding `fs.protected_fifos` to `1`](#ubuntu-2404-99-protect-linksconf-overriding-fsprotected_fifos-to-1)
- [[ubuntu-24.04] `dnscrypt-proxy` Cold-Boot DoH Bootstrap Race After Reboot](#ubuntu-2404-dnscrypt-proxy-cold-boot-doh-bootstrap-race-after-reboot)
- [[ubuntu-24.04] Silent UFW Removal by `iptables-persistent` / `netfilter-persistent`](#ubuntu-2404-silent-ufw-removal-by-iptables-persistent--netfilter-persistent)
- [[ubuntu-24.04] Minimal Cloud / VPS `/etc/hosts` Missing Trailing Newline](#ubuntu-2404-minimal-cloud--vps-etchosts-missing-trailing-newline)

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

### [control-host] WSL2 / Transparent Proxy / NAT TCP Handshake on Closed SSH Ports
- **Recorded**: 2026-12-02
- **Observed Nuance**: From control hosts using mirrored/NAT or transparent VPN networking (e.g., optional WSL2 setups), TCP connection probes (`nc -z`) against offline VMware guest IPs or closed ports (e.g., `2222` before hardening) can receive synthetic TCP SYN/ACK handshakes and then time out waiting for server data, causing `detect_connection_profile()` to misclassify initial provisioning as a repeat hardened run.
- **Applied Remediation**: Updated `probe_tcp_port()` in `lib/deploy_ssh.sh` to verify an actual `SSH-` protocol banner (with `SSH_BANNER_PROBE_TIMEOUT_SEC=3`) via `python3` socket connect + `recv` (or Bash `/dev/tcp` fallback), matching `vmware_ctl.sh`'s `tcp_port_open()` guarantee.

---

### [ubuntu-24.04] Apport Service Overriding `fs.suid_dumpable` to `2`
- **Recorded**: 2026-12-07
- **Observed Nuance**: Default Ubuntu 24.04/26.04 cloud and VPS images ship with `apport.service` enabled (`/etc/default/apport` with `enabled=1`) as a SysV-generated unit (`/etc/init.d/apport`) that is omitted from `systemctl list-unit-files` until masked. Simply masking `apport.service` leaves the already-active `exited` unit running until reboot, and on startup `apport` sets `/proc/sys/fs/suid_dumpable` to `2`.
- **Applied Remediation**: In `lib/phase4_kernel.sh`, set `enabled=0` in `/etc/default/apport`, unconditionally execute `systemctl stop`, `systemctl disable`, and `systemctl mask` for `apport.service`, `apport-autoreport.timer`, `apport-autoreport.path`, and `apport-forward.socket` (plus `/etc/init.d/apport stop` and `systemctl daemon-reload`), deploy CIS `/etc/security/limits.d/99-hardening-coredump.conf` (`* hard core 0`), run `sysctl --system` afterwards, and verify `fs.suid_dumpable == 0` in both Phase 4 and `lib/verify_system.sh`.

---

### [ubuntu-24.04] `99-protect-links.conf` Overriding `fs.protected_fifos` to `1`
- **Recorded**: 2026-12-07
- **Observed Nuance**: On Ubuntu 24.04 LTS, `/usr/lib/sysctl.d/99-protect-links.conf` sets `fs.protected_fifos = 1`. Because `sysctl --system` applies drop-ins in lexicographical order, `/etc/sysctl.d/99-hardening.conf` (`99-h*`) executes before `99-protect-links.conf` (`99-p*`) and `99-sysctl.conf` (`99-s*`), leaving `fs.protected_fifos` at `1` instead of CIS-hardened `2`.
- **Applied Remediation**: Deploy Phase 4 kernel tuning to `/etc/sysctl.d/99-zz-hardening.conf` (and remove legacy `/etc/sysctl.d/99-hardening.conf` after backup) so hardening values apply strictly last across all `/usr/lib/sysctl.d/` and `/etc/sysctl.d/` drop-ins, and assert `fs.protected_fifos == 2` in Phase 4 and `lib/verify_system.sh`.

---

### [ubuntu-24.04] `dnscrypt-proxy` Cold-Boot DoH Bootstrap Race After Reboot
- **Recorded**: 2026-12-07
- **Observed Nuance**: Ubuntu 24.04 ships `dnscrypt-proxy` 2.0.45 ordered `After=network.target` without `network-online.target`. Immediately after reboot, `dnscrypt-proxy` attempts bootstrap DNS resolution before DHCP/default gateway is ready and logs `System DNS configuration not usable yet` for ~12s before DoH servers become live, causing single-shot `dig @127.0.0.1` checks right after SSH readiness to fail.
- **Applied Remediation**: Deploy `/etc/systemd/system/dnscrypt-proxy.service.d/99-network-online.conf` (`After=network-online.target`, `Wants=network-online.target`) in `lib/phase5_doh_nginx.sh`, and retry `Local DoH Query` up to `MAX_SERVICE_WAIT_ATTEMPTS` in `lib/verify_network.sh`.

---

### [ubuntu-24.04] Silent UFW Removal by `iptables-persistent` / `netfilter-persistent`
- **Recorded**: 2026-12-07
- **Observed Nuance**: Installing `iptables-persistent` or `netfilter-persistent` via downstream provisioning scripts on Ubuntu 24.04/26.04 silently removes `ufw` via APT package conflicts, leaving the host firewall inactive and breaking Fail2ban jails configured with `banaction = ufw`.
- **Applied Remediation**: In `lib/phase3_perimeter.sh`, deploy `/etc/apt/preferences.d/99-hardening-firewall` (`Pin-Priority: -1` for `iptables-persistent` and `netfilter-persistent` when `PROTECT_UFW_APT_PIN="true"`), validate the active `FAIL2BAN_BANACTION` backend before rendering `/etc/fail2ban/jail.local`, conditionally toggle Nginx jails via `FAIL2BAN_ENABLE_NGINX_JAILS="auto"`, and audit UFW rules, APT pins, and Fail2ban action logs in `lib/verify_network.sh`.

---

### [ubuntu-24.04] Minimal Cloud / VPS `/etc/hosts` Missing Trailing Newline
- **Recorded**: 2026-12-07
- **Observed Nuance**: Some minimal cloud and VPS templates ship `/etc/hosts` without a trailing newline (`\n`). Standard `echo "..." >> /etc/hosts` appends `127.0.1.1 ...` directly onto the last host entry (`<ip><hostname>127.0.1.1 ...`), corrupting `hostname -f` resolution.
- **Applied Remediation**: Added `append_line_safely()` in `lib/common.sh` (migrated all `>>` appends across `lib/phase1_iam.sh`, `lib/phase5_doh_nginx.sh`, and `lib/common.sh`) and `update_hosts_file()` in `lib/phase1_iam.sh` to repair pre-existing concatenated lines and update `127.0.1.1` idempotently.
