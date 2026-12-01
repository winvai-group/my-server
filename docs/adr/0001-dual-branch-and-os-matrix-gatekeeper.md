# 0001. Dual-Branch Strategy & Ubuntu LTS Dual-Tier Matrix Gatekeeper

- **Status**: Accepted
- **Date**: 2026-11-29

## Context
`linux-hardening-setup` mutates security-critical OS subsystems (OpenSSH, UFW, sysctl, AppArmor, Fail2ban, Nginx, auditd) exclusively across **Ubuntu 24.04 LTS** and **Ubuntu 26.04 LTS**. Regressions on either LTS release can lock administrators out of remote servers, while Docker containers alone cannot verify `systemd`, AppArmor, or live UFW rules.

## Decision
1. Enforce a **Dual-Branch Topology** (`develop` for integration, `main` for immutable production releases) with ephemeral agent worktree branches merged into `develop` via **Squash & Merge** (auto-deleted on merge) and promoted from `develop` to `main` via **Merge Commit** PRs.
2. Block direct commits and force-pushes to `main` via `.agents/hooks/git-hooks/{pre-commit,pre-push}` and `.agents/hooks/pre-tool-check.sh`.
3. Maintain strict **1:1 parity across both Ubuntu LTS targets** (`ubuntu-24.04`, `ubuntu-26.04`) and enforce dual-tier verification bound to `code_tree_hash` in `.agents/knowledge/os-matrix-state.json`:
   - `docker_smoke`: automated CI dry-run and unit test verification on PRs into `develop` and `main`.
   - `real_host_e2e`: sequential full deployment (`deploy.sh` + `--verify`) on clean VMware clones (1 running VM at a time) before promoting `develop` -> `main`.

## Consequences
- **Positive**: Production `main` is verified on real kernels, systemd, and AppArmor across both active Ubuntu LTS targets without RAM exhaustion or false confidence from `--dry-run` containers.
- **Trade-off**: Promotion from `develop` to `main` requires completing the sequential 2-VM verification run before merging.
