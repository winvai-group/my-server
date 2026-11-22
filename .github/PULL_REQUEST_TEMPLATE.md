## Description
Provide a concise explanation of the changes introduced in this pull request and the problem they solve.

## Type of Change
- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality or OS support)
- [ ] Hardening enhancement (alignment with CIS / NIST benchmark updates)
- [ ] Documentation update (README.md, README_RU.md, runbooks)

## Production Invariants & Pre-Commit Checklist
- [ ] **Zero Magic Numbers**: Verified zero hardcoded IPs, ports, accounts, or magic numbers (`.agents/scripts/audit-magic-numbers.sh` passes).
- [ ] **Documentation Sync**: Both `README.md` and `README_RU.md` have been updated and synchronized (`.agents/scripts/audit-doc-sync.sh` passes).
- [ ] **GitHub Readiness**: Repository standards verified (`.agents/scripts/audit-github.sh` passes).
- [ ] **OS Compatibility Matrix Tested**:
  - [ ] Ubuntu 22.04 LTS
  - [ ] Ubuntu 24.04 LTS
  - [ ] Ubuntu 26.04 LTS
  - [ ] Debian 11 (Bullseye)
  - [ ] Debian 12 (Bookworm)
  - [ ] Debian 13 (Trixie)
  - [ ] AlmaLinux 9
  - [ ] AlmaLinux 10.2
  - [ ] CentOS Stream 9
  - [ ] Fedora 45+
- [ ] **Gatekeeper Clearance**: Verified clearance via `.agents/scripts/gatekeeper-main.sh`.
