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
   All three GitHub Rulesets (`protect-develop`, `protect-main`, `protect-release-tags`) enforce `required_signatures: true` on GitHub Free (Public). Under `Squash & Merge`, GitHub requires **all source commits in the PR branch** to be signed. Configure your dedicated release signing subkey first (fingerprints are maintained solely in `governance/README.md`):
   ```bash
   git config --local user.signingkey "<RELEASE_SUB_FPR>!"
   git config --local commit.gpgsign true
   ```
   Use the unified workflow orchestrator (`.agents/scripts/dev-workflow.sh`) or `Makefile` targets:
   ```bash
   # 0. Verify all 10 required DevSecOps tools are installed (fail-closed)
   make doctor
   # See README.md Section 8 ("Local Prerequisites & DevSecOps Tooling Installation") for SHA-256-verified setup:
   # shellcheck, shfmt, actionlint, yamllint, ruff, gitleaks, kcov, trivy, docker, gh
   # (zizmor runs additionally in GitHub Actions CI and is not required locally)

   # 1. Start a clean worktree from origin/develop (auto-installs Git hooks)
   make worktree-new BRANCH=feat/my-change
   # Or: .agents/scripts/dev-workflow.sh worktree-new --branch feat/my-change

   # 2. Run unified local quality gate (doctor, lint, test, audit, sync-docs --check, audit-secrets, trivy)
   make check
   # Or auto-fix formatting & doc tables first: .agents/scripts/dev-workflow.sh check --fix

   # 3. Rebase onto origin/develop, run check, push, and open/update PR -> develop
   make pr-develop
   # Optional auto-merge: .agents/scripts/dev-workflow.sh pr-develop --auto-squash

   # 4. Merge PR via Squash & Merge (GitHub UI), then prune merged worktrees
   make worktree-prune

   # 5. Prepare release: run check, 8/8 Docker + sequential 8/8 VMware matrix
   #    If os-matrix-state.json.asc is missing/stale, release-pr exits 2 and prints the exact signing command.
   git checkout develop && git pull origin develop
   make release-pr BUMP=patch

   # 6. Sign the verified 8/8 matrix state (operator-only; forbidden in CI), then resume release-pr
   MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh
   .agents/scripts/dev-workflow.sh release-pr --bump patch --reuse-valid-matrix
   # -> GitHub UI: Squash & Merge chore/release-v<NEW_VER> -> develop

   # 7. Promote develop -> main via Release PR (zero VM/Docker rebuilds)
   git checkout develop && git pull origin develop
   make promote-main
   # -> GitHub UI: Merge Commit develop -> main after Main Branch Gatekeeper passes

   # 8. Create and push the GPG-signed annotated release tag on main (triggers release.yml)
   #    release.yml waits for the 15-minute wait_timer on environment: release before publishing.
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"

   # 9. Deploy to any target server & run non-destructive live probes (optional)
   make cd CD_CONFIG=config/cd-prod.conf
   make verify-live CD_CONFIG=config/cd-prod.conf
   ```
   **Check parity:** `pre-commit` runs 9 fast commit-time checks (no `actionlint`, unit tests, `sync-docs`, or `trivy`); `make check` runs all local gates (incl. `doctor`, `ruff`, `trivy`); GitHub Actions `ci.yml` additionally runs `zizmor`, `kcov >= 60%` (15 per-module floors), `Dependency Review`, `CodeQL (actions)`, and the `ubuntu-24.04`/`26.04` Docker matrix.
   Individual targets (`make hooks`, `make lint`, `make test`, `make audit`, `make audit-secrets`) remain available. Architectural decisions are recorded in `docs/adr/` (see `docs/adr/README.md`).

3. **Submitting Changes**:
   - Stage synchronized documentation (`README.md` and `README_RU.md`) whenever flags, variables, or behavior change.
   - Submit a pull request targeting `develop` (Squash & Merge; all PR commits must be GPG-signed).
   - Merges into `main` are reserved exclusively for validated releases cleared by `.agents/scripts/gatekeeper-main.sh` (`8/8 docker_smoke` + `8/8 real_host_e2e`, 2 OS × 4 profiles, reboot + live, plus valid `.agents/knowledge/os-matrix-state.json.asc`).
   - Production hotfixes backport into `develop` via a `cherry-pick` branch (`chore/backport-vX.Y.Z -> develop`, Squash & Merge) to preserve `protect-develop` ruleset compatibility.
