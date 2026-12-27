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
- **Short-lived worktree branches**: Created from `origin/develop`, merged via **Squash & Merge** PR into `develop`, auto-deleted on GitHub, and pruned locally via `make worktree-prune` (`.agents/scripts/worktree-cleanup.sh --prune`).
- **Gatekeeper**: Merges into `main` are blocked unless both **canonical Ubuntu LTS targets** (`ubuntu-24.04`, `ubuntu-26.04`) × all **4 required profiles** (`standalone-web`, `supabase-stack`, `vpn-gateway`, `vpn-nftables`) pass both `docker_smoke` (8/8) and `real_host_e2e` (8/8, with `verify_reboot=true` and `verify_live=true`) for the active `code_tree_hash`.

---

## Automated End-to-End Orchestrator (`.agents/scripts/dev-workflow.sh` / `Makefile`)

| Step | Makefile Target | Direct Script Invocation | Purpose |
| :--- | :--- | :--- | :--- |
| 1. Start task | `make worktree-new BRANCH=feat/<name>` | `.agents/scripts/dev-workflow.sh worktree-new --branch feat/<name>` | Fetch `origin/develop`, create worktree/branch, install Git hooks |
| 2. Local gate | `make check` | `.agents/scripts/dev-workflow.sh check [--fix]` | Run `lint`, `test`, `audit`, `audit-secrets`, and `sync-docs.sh --check` |
| 3. PR to develop | `make pr-develop` | `.agents/scripts/dev-workflow.sh pr-develop [--auto-squash]` | Rebase onto `origin/develop`, run `check`, push, open/update PR -> `develop` |
| 4. Prune | `make worktree-prune` | `.agents/scripts/worktree-cleanup.sh --prune` | Remove merged clean worktrees and local branches |
| 5. Release prep PR | `make release-pr BUMP=<type>` | `.agents/scripts/dev-workflow.sh release-pr --bump <type>` | Run `check`, Docker + VMware matrix, branch `chore/release-v<NEW_VER>`, bump `VERSION`/`CHANGELOG.md`, open PR `chore/release-v<NEW_VER> -> develop` |
| 6. Promote to main | `make promote-main` | `.agents/scripts/dev-workflow.sh promote-main` | Verify `VERSION`/`CHANGELOG.md` and `gatekeeper-main.sh` on `develop` (zero VM rebuilds), open/update Release PR `develop -> main` |

All `dev-workflow.sh` subcommands support `--dry-run` for safe command preview.

---

## Standard Operating Procedures (SOP)

### SOP-1: Agent Worktree Task Delivery (`-> develop`)
1. Create a clean worktree from `origin/develop`:
   ```bash
   make worktree-new BRANCH=feat/<name>
   ```
2. Implement modular changes adhering to Zero Magic Numbers and synchronized docs (`README.md` & `README_RU.md`).
3. Validate locally & open PR to `develop`:
   ```bash
   make check
   make pr-develop
   # Or with auto-squash enabled:
   .agents/scripts/dev-workflow.sh pr-develop --auto-squash
   ```
4. Wait for GitHub `CI Quality Gate` green and **Squash & Merge** into `develop`, then clean up:
   ```bash
   make worktree-prune
   ```

### SOP-2: Sequential VMware E2E & Release Promotion (`develop -> main -> CD`)
1. On clean `develop`, prepare the release-prep PR (`chore/release-v<NEW_VER> -> develop`):
   ```bash
   make release-pr BUMP=patch
   # Optional flags:
   # .agents/scripts/dev-workflow.sh release-pr --bump minor --snapshot-revert
   # .agents/scripts/dev-workflow.sh release-pr --bump patch --reuse-valid-matrix
   ```
   This checks for branch collisions (fail-closed), runs `check`, `.agents/scripts/run-docker-matrix.sh --profiles all --record`, `.agents/scripts/run-vmware-matrix.sh --reclone --profiles all --verify-reboot --verify-live`, pre-bump `gatekeeper-main.sh --branch main`, creates `chore/release-v<NEW_VER>` directly from `origin/develop` (leaving local `develop` untouched), commits `os-matrix-state.json` (if modified) and `.agents/scripts/release-version.sh --bump <type>` (`VERSION` + `CHANGELOG.md` only), verifies `gatekeeper-main.sh --branch main --commit HEAD`, pushes `chore/release-v<NEW_VER>` (no force), and opens PR `chore/release-v<NEW_VER> -> develop`.
2. Wait for green CI and **Squash & Merge** `chore/release-v<NEW_VER>` into `develop`.
3. Pull `develop` and open the Release PR `develop -> main` (zero VM/Docker rebuilds):
   ```bash
   git checkout develop && git pull origin develop
   make promote-main
   ```
   This validates `VERSION`, `CHANGELOG.md`, and `gatekeeper-main.sh --branch main --commit HEAD`, then creates or updates the Release PR `develop -> main` — stopping for human review & **Merge Commit**.
4. Merge the Release PR `develop -> main` via **Merge Commit** after `Main Branch Gatekeeper` passes.
5. Pull `main`, create and push annotated tag `v$(cat VERSION)` to publish GitHub Release + SBOM:
   ```bash
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"
   ```
6. Deploy to any target CD server (VPS, bare-metal, cloud VM, or local VM) using the exact same `*.conf` for initial and repeat runs:
   ```bash
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>
   # Or via Makefile: make cd CD_CONFIG=<path/to/server.conf>
   # Optional VMware lab CD clone: .agents/scripts/run-vmware-matrix.sh --cd
   ```

### SOP-3: Production Hotfix
1. Branch `hotfix/<fix-name>` from `main`.
2. Fix, update docs, run `make check`, verify via Docker + VMware, bump `patch` version.
3. Open PR `hotfix/<fix-name> -> main` (Merge Commit), tag `vX.Y.Z` on `main`, and backport `main -> develop` via PR.
