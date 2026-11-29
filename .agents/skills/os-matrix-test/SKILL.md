---
name: os-matrix-test
description: >-
  Use this skill to orchestrate, execute, and verify cross-distro test suites across the
  8 mandatory Linux OS targets (Docker smoke + sequential VMware real-host E2E), enforcing
  the main branch gatekeeper.
---

# Cross-Distro 8-OS Matrix Testing & Verification

## Canonical 8 OS Targets (1:1 Docker ↔ VMware)
1. `ubuntu-24.04` (Ubuntu 24.04 LTS — `clone-test-u2404ser64b`)
2. `ubuntu-26.04` (Ubuntu 26.04 LTS — `clone-test-u2604ser64b`)
3. `debian-13` (Debian 13.8 Trixie — `clone-test-d138ser64b`)
4. `almalinux-9` (AlmaLinux 9.9 — `clone-test-al99ser64b`)
5. `almalinux-10.3` (AlmaLinux 10.3 — `clone-test-al103ser64b`)
6. `centos-9-stream` (CentOS Stream 9 — `clone-test-cos9ser64b`)
7. `centos-10-stream` (CentOS Stream 10 — `clone-test-cos10ser64b`)
8. `fedora-45` (Fedora 45 — `clone-test-f45ser64b`)

## Procedure

1. **Check Dual-Tier Matrix Status**:
   ```bash
   .agents/scripts/gatekeeper-main.sh --summary
   ```

2. **Run 8-OS Docker Smoke & Unit Suite**:
   ```bash
   .agents/scripts/run-docker-matrix.sh --record
   ```

3. **Run Sequential VMware Real-Host E2E (1 Clean Clone at a Time)**:
   Ensure local git-ignored `config/vmware-lab.conf` is populated from `config/vmware-lab.conf.example`.
   ```bash
   # Preview steps without booting VMs
   .agents/scripts/run-vmware-matrix.sh --dry-run

   # Execute all 8 targets sequentially (Full Clone from test-* or revert clean-baseline)
   .agents/scripts/run-vmware-matrix.sh --reclone
   ```

4. **Verify Main Gatekeeper Clearance**:
   ```bash
   .agents/scripts/gatekeeper-main.sh --branch main
   ```

5. **Content Delivery (CD) After Main Release**:
   ```bash
   .agents/scripts/run-vmware-matrix.sh --cd
   ```
