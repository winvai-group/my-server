# Rule: Ubuntu LTS Compatibility & Main Branch Gatekeeper

## 1. Supported Operating Systems
The project (`linux-hardening-setup`) is architected and validated **exclusively** for Ubuntu LTS releases:
1. **Ubuntu 24.04 LTS** (Noble Numbat)
2. **Ubuntu 26.04 LTS** (Resolute Raccoon)

## 2. Mandatory Testable Matrix (`2 Ubuntu LTS × 4 Profiles = 8 Runs` — 1:1 Docker ↔ VMware)
Every production release must be validated across both canonical targets and all 4 required profiles defined in `.agents/knowledge/matrix-profiles.json`:
- **OS Targets:** `ubuntu-24.04`, `ubuntu-26.04`
- **Required Profiles:** `standalone-web`, `colocated-containers`, `vpn-gateway`, `vpn-nftables`

## 3. Strict Main Branch Gatekeeper Invariant (Schema v2 Dual-Tier)
- **Prohibition**: Merging into or updating the `main` branch is STRICTLY PROHIBITED unless all **8/8** `(OS × Profile)` combinations have verified passing results (`PASS`) for **both** `docker_smoke` and `real_host_e2e` (with `verify_reboot=true` and `verify_live=true`) matching the active `code_tree_hash` in `.agents/knowledge/os-matrix-state.json`.
- **Per-Profile Isolation**: Under `--reclone`, clone once per OS and revert `clean-baseline` before every profile; `--no-reset` is prohibited for more than 1 profile.
- **Sequential VMware Constraint**: Real VMware test clones (`clone-test-*`) must be executed strictly **one VM at a time** via `.agents/scripts/run-vmware-matrix.sh` using clean clones from `test-*` golden templates (which must never be booted directly).
- **Enforcement**: Run `.agents/scripts/gatekeeper-main.sh --branch main` to verify clearance before merging or tagging on `main`.
