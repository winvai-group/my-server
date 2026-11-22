# Rule: Cross-Distro OS Compatibility & Main Branch Gatekeeper

## 1. Supported Operating Systems
The project (`linux-hardening-setup`) is architected exclusively for two major Linux families:
1. **Debian / Ubuntu Family**
2. **RHEL / CentOS / Fedora Family**

## 2. Mandatory Testable Matrix (10 Targets)
Every production release and pull request must be validated across the following 10 testable targets:
- `ubuntu-22.04` (Ubuntu 22.04 LTS)
- `ubuntu-24.04` (Ubuntu 24.04 LTS)
- `ubuntu-26.04` (Ubuntu 26.04 LTS)
- `debian-11` (Debian 11 Bullseye)
- `debian-12` (Debian 12 Bookworm)
- `debian-13` (Debian 13 Trixie)
- `almalinux-9` (AlmaLinux 9)
- `almalinux-10.2` (AlmaLinux 10.2)
- `centos-9-stream` (CentOS Stream 9)
- `fedora-45` (Fedora 45)

## 3. Strict Main Branch Gatekeeper Invariant
- **Prohibition**: Merging into or updating the `main` branch is STRICTLY PROHIBITED unless all 10 OS targets have verified passing test results (`PASS`) for the current commit recorded in `.agents/knowledge/os-matrix-state.json`.
- **Enforcement**: Run `.agents/scripts/gatekeeper-main.sh --branch main` to verify clearance before any merge or tag on `main`.
