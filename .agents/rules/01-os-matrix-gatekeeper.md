# Rule: Ubuntu LTS Compatibility & Main Branch Gatekeeper

## 1. Supported Operating Systems
The project (`linux-hardening-setup`) is architected and validated **exclusively** for Ubuntu LTS releases:
1. **Ubuntu 24.04 LTS** (Noble Numbat)
2. **Ubuntu 26.04 LTS** (Resolute Raccoon)

## 2. Mandatory Testable Matrix (2 Targets — 1:1 Docker ↔ VMware)
Every production release and pull request must be validated across both canonical targets:
- `ubuntu-24.04` (Ubuntu 24.04 LTS)
- `ubuntu-26.04` (Ubuntu 26.04 LTS)

## 3. Strict Main Branch Gatekeeper Invariant (Dual-Tier)
- **Prohibition**: Merging into or updating the `main` branch is STRICTLY PROHIBITED unless both Ubuntu LTS targets have verified passing results (`PASS`) for **both** `docker_smoke` and `real_host_e2e` matching the active `code_tree_hash` in `.agents/knowledge/os-matrix-state.json`.
- **Sequential VMware Constraint**: Real VMware test clones (`clone-test-*`) must be executed strictly **one VM at a time** via `.agents/scripts/run-vmware-matrix.sh` using clean clones from `test-*` golden templates (which must never be booted directly).
- **Enforcement**: Run `.agents/scripts/gatekeeper-main.sh --branch main` to verify clearance before merging or tagging on `main`.
