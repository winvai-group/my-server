---
name: os-matrix-test
description: >-
  Use this skill to orchestrate, execute, and verify multi-profile test suites
  across the 2 canonical Ubuntu LTS targets (24.04 & 26.04) x 4 required
  profiles (Docker smoke + sequential VMware real-host E2E with reboot & live
  probes), enforcing the main branch gatekeeper (schema v2).
---

# Ubuntu LTS Multi-Profile Matrix Testing & Verification (`2 × 4 = 8`)

## Canonical Ubuntu LTS Targets (1:1 Docker ↔ VMware)
1. `ubuntu-24.04` (Ubuntu 24.04 LTS — `clone-test-u2404ser64b`)
2. `ubuntu-26.04` (Ubuntu 26.04 LTS — `clone-test-u2604ser64b`)

## Required Profiles (`.agents/knowledge/matrix-profiles.json`)
1. `standalone-web`
2. `supabase-stack`
3. `vpn-gateway`
4. `vpn-nftables`

## Procedure

1. **Validate Profile Manifest & Check Dual-Tier Matrix Status**:
   ```bash
   make matrix-profiles
   .agents/scripts/gatekeeper-main.sh --summary
   ```

2. **Run Ubuntu 24.04 & 26.04 × 4-Profile Docker Smoke & Unit Suite**:
   ```bash
   .agents/scripts/run-docker-matrix.sh --profiles all --record
   ```

3. **Run Sequential VMware Real-Host E2E (1 Clean Clone at a Time, 8 Runs Total)**:
   Ensure local git-ignored `config/vmware-lab.conf` is populated from `config/vmware-lab.conf.example`.
   ```bash
   # Preview all 8 (OS x Profile) runs without booting VMs
   .agents/scripts/run-vmware-matrix.sh --profiles all --dry-run

   # Execute all 8 runs sequentially (Full Clone once per OS + clean-baseline revert before every profile)
   # Both --verify-reboot and --verify-live are ON by default
   .agents/scripts/run-vmware-matrix.sh --reclone --profiles all

   # Optional: export git-ignored local config/profiles/*.conf (0600) for selective manual debugging
   make export-profiles
   ```

4. **Verify Main Gatekeeper Clearance (8/8 Docker + 8/8 VMware with reboot + live)**:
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
