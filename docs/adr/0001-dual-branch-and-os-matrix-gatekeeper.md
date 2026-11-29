# 0001. Dual-Branch Strategy & 8-OS Dual-Tier Matrix Gatekeeper

- **Status**: Accepted
- **Date**: 2026-11-29

## Context
`linux-hardening-setup` mutates security-critical OS subsystems (OpenSSH, UFW/firewalld, sysctl, AppArmor/SELinux, Fail2ban, Nginx, auditd) across two distinct Linux families (Debian/Ubuntu and RHEL/CentOS/Fedora) spanning 8 canonical distributions. Regressions on any single distribution can lock administrators out of remote servers, while Docker containers alone cannot verify `systemd`, SELinux/AppArmor, or live firewall rules.

## Decision
1. Enforce a **Dual-Branch Topology** (`develop` for integration, `main` for immutable production releases) with ephemeral agent worktree branches merged into `develop` via **Squash & Merge** (auto-deleted on merge) and promoted from `develop` to `main` via **Merge Commit** PRs.
2. Block direct commits and force-pushes to `main` via `.agents/hooks/git-hooks/{pre-commit,pre-push}` and `.agents/hooks/pre-tool-check.sh`.
3. Maintain strict **1:1 parity across 8 OS targets** (`ubuntu-24.04`, `ubuntu-26.04`, `debian-13`, `almalinux-9`, `almalinux-10.3`, `centos-9-stream`, `centos-10-stream`, `fedora-45`) and enforce dual-tier verification bound to `code_tree_hash` in `.agents/knowledge/os-matrix-state.json`:
   - `docker_smoke`: automated CI dry-run and unit test verification on PRs into `develop` and `main`.
   - `real_host_e2e`: sequential full deployment (`deploy.sh` + `--verify`) on clean VMware clones (1 running VM at a time) before promoting `develop` -> `main`.

## Consequences
- **Positive**: Production `main` is verified on real kernels, systemd, and MAC subsystems across all 8 distributions without RAM exhaustion or false confidence from `--dry-run` containers.
- **Trade-off**: Promotion from `develop` to `main` requires completing the sequential 8-VM verification run before merging.
