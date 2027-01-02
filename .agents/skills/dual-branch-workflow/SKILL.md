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
- **Gatekeeper**: Merges into `main` are blocked unless both **canonical Ubuntu LTS targets** (`ubuntu-24.04`, `ubuntu-26.04`) × all **4 required profiles** (`standalone-web`, `colocated-containers`, `vpn-gateway`, `vpn-nftables`) pass both `docker_smoke` (8/8) and `real_host_e2e` (8/8, with `verify_reboot=true` and `verify_live=true`) for the active `code_tree_hash`.

---

## Automated End-to-End Orchestrator (`.agents/scripts/dev-workflow.sh` / `Makefile`)

| Step | Makefile Target | Direct Script Invocation | Purpose |
| :--- | :--- | :--- | :--- |
| 1. Start task | `make worktree-new BRANCH=feat/<name>` | `.agents/scripts/dev-workflow.sh worktree-new --branch feat/<name>` | Fetch `origin/develop`, create worktree/branch, install Git hooks |
| 2. Local gate | `make check` | `.agents/scripts/dev-workflow.sh check [--fix]` | Run `doctor` (10 tools), `lint`, `test`, `audit`, `sync-docs.sh --check`, `audit-secrets`, and `trivy` (`zizmor` runs in CI) |
| 3. PR to develop | `make pr-develop` | `.agents/scripts/dev-workflow.sh pr-develop [--auto-squash]` | Rebase onto `origin/develop`, run `check`, push, open/update PR -> `develop` |
| 4. Prune | `make worktree-prune` | `.agents/scripts/worktree-cleanup.sh --prune` | Remove merged clean worktrees and local branches (`make worktree-clean` is dry-run only) |
| 5. Matrix sign (Human) | *(operator only)* | `MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh` | Sign `.agents/knowledge/os-matrix-state.json.asc` after 8/8 Docker + VMware pass (see `governance/README.md`) |
| 6. Release prep PR | `make release-pr BUMP=<type>` | `.agents/scripts/dev-workflow.sh release-pr --bump <type>` | Run `check`, Docker + VMware matrix (or `--reuse-valid-matrix`), require valid `.asc`, branch `chore/release-v<NEW_VER>`, commit `os-matrix-state.json` + `.asc` + `VERSION`/`CHANGELOG.md`, open PR -> `develop` |
| 7. Promote to main | `make promote-main` | `.agents/scripts/dev-workflow.sh promote-main` | Verify `VERSION`/`CHANGELOG.md` and `gatekeeper-main.sh` on `develop` (zero VM rebuilds), open/update Release PR `develop -> main` |

All `dev-workflow.sh` subcommands support `--dry-run` for safe command preview.

## Agent vs. Human Execution Boundaries (`pre-tool-check.sh`)

- **All rulesets enforce `required_signatures: true`** (GitHub Free Public). Under `Squash & Merge`, all PR branch commits must be signed (`git config --local user.signingkey "<RELEASE_SUB_FPR>!"`, `git config --local commit.gpgsign true`; fingerprints live in `governance/README.md`).
- **Agent MUST stop and hand off to Human for:**
  1. Direct `gh pr merge` (use GitHub UI, or `make pr-develop` with `--auto-squash` via the script).
  2. Signing `.agents/knowledge/os-matrix-state.json.asc` (`sign-matrix-state.sh` is blocked in CI and holds operator subkey).
  3. **Merge Commit** on Release PR `develop -> main` (preserves ancestry per `protect-main`).
  4. Pushing release tags (`git push origin "v$(tr -d '[:space:]' < VERSION)"` is blocked by `TAG` guard in `pre-tool-check.sh`).
- **Also blocked by `pre-tool-check.sh`:** manual `git push --force-with-lease` (use `make pr-develop`), `eval`, `bash -c`/`sh -c`, `--no-verify`, `--skip-gatekeeper`, and editing protected `.agents/knowledge/os-matrix-state.json*`, `matrix-profiles.json`, `matrix-attestor-pubkey.asc`, `.agents/hooks/`, or `.agents/rules/`.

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
   # Or with auto-squash enabled (script-level):
   .agents/scripts/dev-workflow.sh pr-develop --auto-squash
   ```
4. Wait for GitHub `CI Quality Gate` green. **Human** performs **Squash & Merge** into `develop` (unless auto-squash was enabled), then clean up:
   ```bash
   make worktree-prune
   ```

### SOP-2: Sequential VMware E2E & Release Promotion (`develop -> main -> CD`)
1. On clean `develop`, run `make release-pr BUMP=patch` (or pre-run Docker + VMware separately):
   ```bash
   make release-pr BUMP=patch
   # Optional flags:
   # .agents/scripts/dev-workflow.sh release-pr --bump minor --snapshot-revert
   # .agents/scripts/dev-workflow.sh release-pr --bump patch --reuse-valid-matrix
   ```
   This checks for branch collisions (fail-closed), runs `check`, `.agents/scripts/run-docker-matrix.sh --profiles all --record`, `.agents/scripts/run-vmware-matrix.sh --reclone --profiles all --verify-reboot --verify-live`, and verifies the detached signature `.agents/knowledge/os-matrix-state.json.asc`. If `.asc` is missing or stale, it exits `2` (`EXIT_CODE_GATE_BLOCKED`) before creating `chore/release-v<NEW_VER>` and prints the exact operator signing command.
2. **Human** signs the verified `8/8` matrix state (only when `.asc` was missing/stale), then resumes `release-pr` preserving the signed `.asc`:
   ```bash
   MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh
   .agents/scripts/dev-workflow.sh release-pr --bump patch --reuse-valid-matrix
   ```
   `release-pr` creates `chore/release-v<NEW_VER>` from `origin/develop`, commits **both** `os-matrix-state.json` and `os-matrix-state.json.asc` (if modified), runs `.agents/scripts/release-version.sh --bump <type>` (`VERSION` + `CHANGELOG.md`), verifies `gatekeeper-main.sh --branch main --commit HEAD`, pushes `chore/release-v<NEW_VER>` (no force), and opens PR `chore/release-v<NEW_VER> -> develop`.
3. Wait for green CI. **Human** performs **Squash & Merge** `chore/release-v<NEW_VER>` into `develop`.
4. Pull `develop` and open the Release PR `develop -> main` (zero VM/Docker rebuilds):
   ```bash
   git checkout develop && git pull origin develop
   make promote-main
   ```
   This validates `VERSION`, `CHANGELOG.md`, and `gatekeeper-main.sh --branch main --commit HEAD`, then creates or updates the Release PR `develop -> main` — stopping for human review & **Merge Commit**.
5. **Human** merges the Release PR `develop -> main` via **Merge Commit** after `Main Branch Gatekeeper` passes.
6. **Human** pulls `main`, creates and pushes the GPG-signed annotated tag `v$(cat VERSION)` (triggers `.github/workflows/release.yml` with a **15-minute `wait_timer`** on `environment: release` before publishing the immutable Release + SBOM + attestations):
   ```bash
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"
   ```
7. Deploy to any target CD server (VPS, bare-metal, cloud VM, or local VM) using the exact same `*.conf` for initial and repeat runs:
   ```bash
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>
   # Or via Makefile: make cd CD_CONFIG=<path/to/server.conf>
   # Optional VMware lab CD clone: .agents/scripts/run-vmware-matrix.sh --cd
   ```

### SOP-3: Production Hotfix (`squash`-only `develop` compatible)
1. Branch `hotfix/<fix-name>` from `main`.
2. Implement fix, sync docs, run `make check`, run `8/8` Docker + `8/8` sequential VMware verification.
3. **Human** signs `.agents/knowledge/os-matrix-state.json.asc` via `sign-matrix-state.sh`, then bump `patch` version (`release-version.sh --bump patch`) and commit `os-matrix-state.json` + `.asc` + `VERSION`/`CHANGELOG.md`.
4. Open PR `hotfix/<fix-name> -> main`; **Human** merges via **Merge Commit** after `Main Branch Gatekeeper` passes.
5. **Human** runs `release-version.sh --tag` on `main` and pushes the signed tag (waits `15-min wait_timer` on `environment: release`).
6. **Backport to `develop`** (compatible with `allowed_merge_methods: ["squash"]` in `governance/ruleset-develop.json`): branch `chore/backport-vX.Y.Z` from `origin/develop`, `git cherry-pick` only the fix commit(s) (do not overwrite `VERSION`/`CHANGELOG.md`/`os-matrix-state.json*` if diverged), run `make check`, open PR `chore/backport-vX.Y.Z -> develop`, and merge via **Squash & Merge**.
