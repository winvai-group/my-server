---
name: dual-branch-workflow
description: >-
  Use this skill to execute the dual-branch workflow (develop & main), manage
  ephemeral agent worktrees, run Ubuntu 24.04 & 26.04 Docker + VMware sequential
  gates, and promote releases or hotfixes.
---

# Dual-Branch Strategy, Worktree Lifecycle & Release Governance

## Branch Architecture

- **Long-lived branches**: Only `develop` (integration / release candidate) and `main` (immutable production).
- **Short-lived worktree branches**: Created from `origin/develop`, merged via **Squash & Merge** PR into `develop`, auto-deleted on GitHub, and pruned locally via `.agents/scripts/worktree-cleanup.sh --prune`.
- **Gatekeeper**: Merges into `main` are blocked unless both **canonical Ubuntu LTS targets** (`ubuntu-24.04`, `ubuntu-26.04`) pass both `docker_smoke` and `real_host_e2e` for the active `code_tree_hash`.

---

## Standard Operating Procedures (SOP)

### SOP-1: Agent Worktree Task Delivery (`-> develop`)
1. Sync with `origin/develop`:
   ```bash
   git fetch origin --prune
   git merge --ff-only origin/develop || git rebase origin/develop
   ```
2. Implement changes adhering to Zero Magic Numbers and modular decomposition.
3. Validate locally:
   ```bash
   make lint test audit audit-secrets
   ```
4. Push branch, open PR into `develop`, verify `CI Quality Gate` (including Ubuntu 24.04 & 26.04 Docker matrix), and **Squash & Merge**.
5. Prune finished worktree:
   ```bash
   .agents/scripts/worktree-cleanup.sh --prune
   ```

### SOP-2: Sequential VMware E2E & Release Promotion (`develop -> main -> CD`)
1. On clean `develop`, verify Docker + sequential VMware matrix (strictly 1 clean `clone-test-*` VM at a time):
   ```bash
   .agents/scripts/run-docker-matrix.sh --record
   .agents/scripts/run-vmware-matrix.sh --reclone
   .agents/scripts/gatekeeper-main.sh --summary
   ```
2. Bump SemVer on `develop`:
   ```bash
   .agents/scripts/release-version.sh --bump <minor|major|patch>
   git push origin develop
   ```
3. Open PR `develop -> main` and merge via **Merge Commit** after `Main Branch Gatekeeper` passes.
4. Pull `main`, create and push annotated tag `v$(cat VERSION)` to publish GitHub Release + SBOM:
   ```bash
   git checkout main && git pull origin main
   RELEASE_TAG="v$(tr -d '[:space:]' < VERSION)"
   git tag -a "${RELEASE_TAG}" -m "Release ${RELEASE_TAG}: Ubuntu 24.04 & 26.04 verified hardening suite"
   git push origin "${RELEASE_TAG}"
   ```
5. Deploy to any target CD server (VPS, bare-metal, cloud VM, or local VM) via `*.conf`:
   ```bash
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>
   # Or via Makefile: make cd CD_CONFIG=<path/to/server.conf>
   # Optional VMware lab CD clone: .agents/scripts/run-vmware-matrix.sh --cd
   ```

### SOP-3: Production Hotfix
1. Branch `hotfix/<fix-name>` from `main`.
2. Fix, update docs, run `make lint test audit audit-secrets`, verify via Docker + VMware, bump `patch` version.
3. Open PR `hotfix/<fix-name> -> main` (Merge Commit), tag `vX.Y.Z`, and backport `main -> develop` via PR.
