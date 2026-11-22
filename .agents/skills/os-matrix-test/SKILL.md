---
name: os-matrix-test
description: >-
  Use this skill to orchestrate, execute, and verify cross-distro test suites across the
  10 mandatory Linux OS targets (Ubuntu 22.04/24.04/26.04, Debian 11/12/13, AlmaLinux 9/10.2,
  CentOS Stream 9, Fedora 45), enforcing the main branch gatekeeper.
---

# Cross-Distro OS Matrix Testing & Verification

This skill provides step-by-step procedures for validating the `linux-hardening-setup` suite across supported Linux distributions.

## Required OS Targets
1. `ubuntu-22.04` (Ubuntu 22.04 LTS)
2. `ubuntu-24.04` (Ubuntu 24.04 LTS)
3. `ubuntu-26.04` (Ubuntu 26.04 LTS)
4. `debian-11` (Debian 11 Bullseye)
5. `debian-12` (Debian 12 Bookworm)
6. `debian-13` (Debian 13 Trixie)
7. `almalinux-9` (AlmaLinux 9)
8. `almalinux-10.2` (AlmaLinux 10.2)
9. `centos-9-stream` (CentOS Stream 9)
10. `fedora-45` (Fedora 45)

## Procedure

1. **Check Matrix Status**:
   View currently tested targets and pending targets:
   ```bash
   .agents/scripts/gatekeeper-main.sh --summary
   ```

2. **Generate Test Configuration**:
   Generate an OS-specific configuration preserving all comments from `server.conf.example`:
   ```bash
   .agents/scripts/generate-test-conf.sh --output config/test-target.conf --set SERVER_IP=<IP> --set INITIAL_USER=<USER>
   ```

3. **Deploy & Verify**:
   Execute deployment against the target host:
   ```bash
   ./deploy.sh --config config/test-target.conf
   ```

4. **Record Test Result**:
   Once verified, record the PASS result:
   ```bash
   .agents/scripts/run-os-matrix.sh --target <os_id> --record PASS --details "Verified PASS on <os_id>"
   ```

5. **Verify Gatekeeper Clearance**:
   Verify that all 10 targets are cleared before merging to `main`:
   ```bash
   .agents/scripts/gatekeeper-main.sh --branch main
   ```
