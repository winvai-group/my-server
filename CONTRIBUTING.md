# Contributing to linux-hardening-setup

Thank you for your interest in contributing to `linux-hardening-setup`!

## Code of Conduct & Production Philosophy
This suite secures production Linux infrastructure. All contributions must adhere to strict production-grade engineering principles:
1. **Zero Magic Numbers**: Never hardcode operational parameters, addresses, or ports. Immutable protocol defaults belong in `lib/constants.sh`; runtime values belong in `config/server.conf`.
2. **Ubuntu LTS Parity**: Changes must function seamlessly across both exclusively supported releases: **Ubuntu 24.04 LTS** and **Ubuntu 26.04 LTS**.
3. **Mandatory Documentation Sync**: Any code or CLI change requires immediate synchronization in both `README.md` (English) and `README_RU.md` (Russian).
4. **Main Branch Gatekeeper**: Code targeting `main` must pass both Docker CI checks and sequential VMware E2E verification across both Ubuntu LTS targets (`ubuntu-24.04`, `ubuntu-26.04`).

## Development & Branching Workflow (Dual-Branch Model)

The project adheres to a strict **Dual-Branch Strategy (`main` & `develop`)**:

1. **Branching Model**:
   - `develop`: Integration and release-candidate line.
   - `main`: Canonical, immutable production source. Direct commits and force-pushes are strictly blocked.
   - Worktree / Feature / Bugfix branches: created from up-to-date `origin/develop`, merged via **Squash & Merge** PR into `develop` (auto-deleted after merge).
   - Release promotion: `develop -> main` via **Merge Commit** PR after 2/2 Ubuntu LTS VMware verification.
   - Production hotfixes: `hotfix/<fix-name>` branched from `main`.

2. **Local Pre-Commit Verification**:
   Before committing, install hooks and run the quality suite (or use `make lint test audit audit-secrets`):
   ```bash
   make hooks
   # Or install pre-commit framework hooks: pre-commit install

   # Syntax, ShellCheck (including tests/*.sh), shfmt, and YAML validation
   make lint

   # Automated unit tests
   make test

   # Quality & secret invariants
   make audit
   make audit-secrets
   ```
   Architectural decisions are recorded in `docs/adr/` (see `docs/adr/README.md`).

3. **Submitting Changes**:
   - Stage synchronized documentation (`README.md` and `README_RU.md`) whenever flags, variables, or behavior change.
   - Submit a pull request targeting `develop` (Squash & Merge).
   - Merges into `main` are reserved exclusively for validated releases cleared by `.agents/scripts/gatekeeper-main.sh` (`2/2 docker_smoke` + `2/2 real_host_e2e` on VMware).
