# Rule: Cross-Distro OS Compatibility & Main Branch Gatekeeper

## 1. Supported Operating Systems
The project (`linux-hardening-setup`) is architected exclusively for two major Linux families:
1. **Debian / Ubuntu Family**
2. **RHEL / CentOS / Fedora Family**

## 2. Mandatory Testable Matrix (8 Targets — 1:1 Docker ↔ VMware)
Every production release and pull request must be validated across the following 8 canonical targets:
- `ubuntu-24.04` (Ubuntu 24.04 LTS)
- `ubuntu-26.04` (Ubuntu 26.04 LTS)
- `debian-13` (Debian 13.8 Trixie)
- `almalinux-9` (AlmaLinux 9.9)
- `almalinux-10.3` (AlmaLinux 10.3)
- `centos-9-stream` (CentOS Stream 9)
- `centos-10-stream` (CentOS Stream 10)
- `fedora-45` (Fedora 45)

## 3. Strict Main Branch Gatekeeper Invariant (Dual-Tier)
- **Prohibition**: Merging into or updating the `main` branch is STRICTLY PROHIBITED unless all 8 OS targets have verified passing results (`PASS`) for **both** `docker_smoke` and `real_host_e2e` matching the active `code_tree_hash` in `.agents/knowledge/os-matrix-state.json`.
- **Sequential VMware Constraint**: Real VMware test clones (`clone-test-*`) must be executed strictly **one VM at a time** via `.agents/scripts/run-vmware-matrix.sh` using clean clones from `test-*` golden templates (which must never be booted directly).
- **Enforcement**: Run `.agents/scripts/gatekeeper-main.sh --branch main` to verify clearance before merging or tagging on `main`.
