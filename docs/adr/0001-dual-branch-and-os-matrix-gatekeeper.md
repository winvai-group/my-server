# 0001. Dual-Branch Strategy & 10-OS Matrix Gatekeeper

- **Status**: Accepted
- **Date**: 2026-11-22

## Context
`linux-hardening-setup` mutates security-critical OS subsystems (OpenSSH, UFW/firewalld, sysctl, AppArmor/SELinux, Fail2ban, Nginx, auditd) across two distinct Linux families (Debian/Ubuntu and RHEL/CentOS/Fedora) spanning 10 distributions. Regressions on any single distribution can lock administrators out of remote servers.

## Decision
1. Enforce a **Dual-Branch Topology** (`develop` for integration, `main` for immutable production releases).
2. Block direct commits and force-pushes to `main` via `.agents/hooks/git-hooks/{pre-commit,pre-push}` and GitHub branch protection.
3. Require all 10 designated OS targets (`ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `debian-11`, `debian-12`, `debian-13`, `almalinux-9`, `almalinux-10.2`, `centos-9-stream`, `fedora-45`) to record `PASS` status for the active commit in `.agents/knowledge/os-matrix-state.json` before promoting `develop` -> `main` (`.agents/scripts/gatekeeper-main.sh`).

## Consequences
- **Positive**: Production `main` remains strictly validated across all 10 distributions; releases are reproducible via SemVer tags (`vMAJOR.MINOR.PATCH`).
- **Trade-off**: Merging to `main` requires explicit matrix verification before promotion, slightly increasing release lead time in exchange for zero-lockout safety.
