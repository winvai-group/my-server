# Contributing to linux-hardening-setup

Thank you for your interest in contributing to `linux-hardening-setup`!

## Table of Contents

- [Code of Conduct & Production Philosophy](#code-of-conduct--production-philosophy)
- [Development & Branching Workflow (Dual-Branch Model)](#development--branching-workflow-dual-branch-model)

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
   - Release promotion: `develop -> main` via **Merge Commit** PR after 8/8 Ubuntu LTS VMware verification (2 OS × 4 profiles, reboot + live).
   - Production hotfixes: `hotfix/<fix-name>` branched from `main`.

2. **Automated DX Workflow & Local Verification**:
   Use the unified workflow orchestrator (`.agents/scripts/dev-workflow.sh`) or `Makefile` targets:
   ```bash
   # 0. Verify all 9 required DevSecOps tools are installed (fail-closed)
   make doctor
   # See README.md Section 9 ("Local Prerequisites & DevSecOps Tooling Installation") for SHA-256-verified setup:
   # shellcheck, shfmt, actionlint, yamllint, gitleaks, kcov, trivy, docker, gh

   # 1. Start a clean worktree from origin/develop (auto-installs Git hooks)
   make worktree-new BRANCH=feat/my-change
   # Or: .agents/scripts/dev-workflow.sh worktree-new --branch feat/my-change

   # 2. Run unified local quality gate (doctor, lint, test, audit, audit-secrets, trivy, sync-docs --check)
   make check
   # Or auto-fix formatting & doc tables first: .agents/scripts/dev-workflow.sh check --fix

   # 3. Rebase onto origin/develop, run check, push, and open/update PR -> develop
   make pr-develop
   # Optional auto-merge: .agents/scripts/dev-workflow.sh pr-develop --auto-squash

   # 4. Prune merged worktrees after PR merge
   make worktree-prune

   # 5. Promote develop -> main via Release PR (runs check + Docker + VMware + SemVer bump)
   make release-pr BUMP=patch
   ```
   Individual targets (`make hooks`, `make lint`, `make test`, `make audit`, `make audit-secrets`) remain available. Architectural decisions are recorded in `docs/adr/` (see `docs/adr/README.md`).

3. **Submitting Changes**:
   - Stage synchronized documentation (`README.md` and `README_RU.md`) whenever flags, variables, or behavior change.
   - Submit a pull request targeting `develop` (Squash & Merge).
   - Merges into `main` are reserved exclusively for validated releases cleared by `.agents/scripts/gatekeeper-main.sh` (`8/8 docker_smoke` + `8/8 real_host_e2e`, 2 OS × 4 profiles, reboot + live, on VMware).
