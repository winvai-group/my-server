---
name: os-matrix-test
description: >-
  Use this skill to orchestrate, execute, and verify test suites across the
  2 canonical Ubuntu LTS targets (24.04 & 26.04 Docker smoke + sequential VMware
  real-host E2E), enforcing the main branch gatekeeper.
---

# Ubuntu LTS Matrix Testing & Verification

## Canonical Ubuntu LTS Targets (1:1 Docker ↔ VMware)
1. `ubuntu-24.04` (Ubuntu 24.04 LTS — `clone-test-u2404ser64b`)
2. `ubuntu-26.04` (Ubuntu 26.04 LTS — `clone-test-u2604ser64b`)

## Procedure

1. **Check Dual-Tier Matrix Status**:
   ```bash
   .agents/scripts/gatekeeper-main.sh --summary
   ```

2. **Run Ubuntu 24.04 & 26.04 Docker Smoke & Unit Suite**:
   ```bash
   .agents/scripts/run-docker-matrix.sh --record
   ```

3. **Run Sequential VMware Real-Host E2E (1 Clean Clone at a Time)**:
   Ensure local git-ignored `config/vmware-lab.conf` is populated from `config/vmware-lab.conf.example`.
   ```bash
   # Preview steps without booting VMs
   .agents/scripts/run-vmware-matrix.sh --dry-run

   # Execute both Ubuntu LTS targets sequentially (Full Clone from test-* or revert clean-baseline)
   .agents/scripts/run-vmware-matrix.sh --reclone
   ```

4. **Verify Main Gatekeeper Clearance**:
   ```bash
   .agents/scripts/gatekeeper-main.sh --branch main
   ```

5. **Content Delivery (CD) After Main Release**:
   ```bash
   # Server-agnostic CD using any standard *.conf file (VPS, bare-metal, VM)
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>

   # Optional local VMware lab CD clone
   .agents/scripts/run-vmware-matrix.sh --cd
   ```
