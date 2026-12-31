# Rule: Dual-Branch Strategy, Worktree Lifecycle & CI/CD Governance

## 1. Dual-Branch Topology & Ephemeral Worktree Flow

The repository maintains **exactly two long-lived branches** (`develop` and `main`) plus short-lived agent worktree branches that are deleted automatically upon PR merge:

```
[ New worktree from origin/develop ]
        |
        v (local: make check)
[ PR -> develop (Squash & Merge by Human or auto-squash, auto-delete branch) ]
        |---> GitHub CI Gate: Fast Lint (incl. zizmor) + Unit/kcov + Trivy + Ubuntu 24.04 & 26.04 Docker Smoke + CodeQL + Dependency Review
        v
[ develop (Integration / Release Candidate) ]
        |
        v (VMware Sequential Matrix: 1 clean clone-test-* VM at a time + Human sign-matrix-state.sh)
[ 8/8 real_host_e2e PASS + .asc + PR chore/release-v<NEW_VER> -> develop (Squash & Merge) ]
        |
        v (make promote-main -> PR develop -> main via Merge Commit by Human + Gatekeeper Check)
[ main (Production Immutable) ] ---> Human signed tag vX.Y.Z ---> 15m wait_timer ---> GitHub Release + SBOM ---> CD (*.conf / clone-dev-*)
```

### A. Ephemeral Worktree Branches & `develop`
- **Base Freshness**: Every `New worktree` task MUST start from up-to-date `origin/develop` (`git fetch origin --prune`).
- **PR Merge Strategy**: Merge worktree/feature branches into `develop` via Pull Request using **Squash & Merge**, with GitHub `delete_branch_on_merge: true` enabled.
- **Worktree Cleanup**: Periodically prune merged local worktrees and branches using `.agents/scripts/worktree-cleanup.sh --prune`.
- **CI Gate for `develop`**:
  1. `bash -n` syntax validation across all `.sh` files and hooks.
  2. `shfmt` Google Shell Style check (`format-code.sh --check`), `yamllint`, and `actionlint`.
  3. `shellcheck -x -e SC1090,SC1091` across scripts, hooks, and `tests/*.sh`.
  4. Automated unit tests (`tests/run_tests.sh`) + `kcov` coverage report.
  5. Gitleaks + Trivy security scans, Zero Magic Numbers, Doc Sync, and GitHub Readiness audits.
  6. Ubuntu 24.04 & 26.04 Docker container smoke (`setup.sh --dry-run`, `deploy.sh --local --dry-run`) & unit tests.

### B. The `main` Branch (Production & Distribution Line)
- **Role**: Canonical, immutable, production-ready source of truth.
- **Rules**:
  - **Zero Direct Commits / Force-Pushes**: Blocked by `.agents/hooks/git-hooks/{pre-commit,pre-push}` and `.agents/hooks/pre-tool-check.sh`.
  - **Promotion via PR (Merge Commit)**: Promote `develop` -> `main` via Pull Request using **Merge Commit** (`required_linear_history: false` so `develop` and `main` never diverge due to rewritten commit SHAs).
  - **Ubuntu LTS Dual-Tier Gatekeeper**: Blocked by `.agents/scripts/gatekeeper-main.sh --branch main` unless both Ubuntu LTS targets x all 4 required profiles (`8/8 docker_smoke` + `8/8 real_host_e2e`, `verify_reboot=true`, `verify_live=true`) record `PASS` with a valid detached GPG signature (`.agents/knowledge/os-matrix-state.json.asc`) for the active `code_tree_hash`.

---

## 2. Semantic Versioning, Signing, Releases & CD

All three rulesets enforce `required_signatures: true` (under `Squash & Merge`, all source commits in the PR branch must be signed). Key fingerprints live solely in `governance/README.md`:
- Release signing key: `git config --local user.signingkey "<RELEASE_SUB_FPR>!" && git config --local commit.gpgsign true`
- Matrix attestation key (operator-only, forbidden in CI): `MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh`

1. Run release preparation from clean `develop` (runs `check`, `8/8` Docker + sequential `8/8` VMware, verifies `.asc`; if `.asc` is missing/stale, exits `2` before branching `chore/release-v<NEW_VER>` and prints the exact operator signing command):
   ```bash
   make release-pr BUMP=<major|minor|patch>
   # After human signs os-matrix-state.json.asc:
   .agents/scripts/dev-workflow.sh release-pr --bump <major|minor|patch> --reuse-valid-matrix
   ```
   **Human** performs **Squash & Merge** on `chore/release-v<NEW_VER> -> develop` after green CI.
2. Pull `develop` and open/update Release PR `develop -> main` (zero VM/Docker rebuilds), then **Human** merges via **Merge Commit** once `Main Branch Gatekeeper` passes:
   ```bash
   git checkout develop && git pull origin develop
   make promote-main
   ```
3. **Human** pulls `main`, creates the GPG-signed annotated tag via `.agents/scripts/release-version.sh --tag`, and pushes it (triggers `.github/workflows/release.yml` on `tags: ['v*']`, waits for **15-min `wait_timer`** on `environment: release`, and publishes the immutable Release + SBOM + `SHA256SUMS` + attestations):
   ```bash
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"
   ```
4. Deploy verified production build to any target Content Delivery server (VPS, bare-metal, cloud VM, or local VM) using its `*.conf` file:
   ```bash
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>
   # Or via Makefile: make cd CD_CONFIG=<path/to/server.conf>
   # Optional local VMware lab CD clone: .agents/scripts/run-vmware-matrix.sh --cd
   ```

---

## 3. Standard Operating Procedures (SOP)

See the Agent vs. Human execution boundary table in `AGENTS.md` Section 9 (enforced by `.agents/hooks/pre-tool-check.sh`).

### SOP-1: Agent Worktree Task (`-> develop`)
1. Create or sync worktree from `origin/develop`:
   ```bash
   make worktree-new BRANCH=feat/<name>
   ```
2. Implement modular changes; synchronize `README.md` & `README_RU.md` if flags/vars/behavior change.
3. Validate locally:
   ```bash
   make check
   ```
4. Open/update PR targeting `develop` via `make pr-develop` (do **not** run manual `git push --force-with-lease`), wait for CI green, **Human** performs **Squash & Merge** (or `--auto-squash` via `pr-develop`; direct `gh pr merge` is blocked by `pre-tool-check.sh`), then prune local worktree via `make worktree-prune`.

### SOP-2: Release Verification & Promotion (`develop -> main -> CD`)
1. Ensure local `develop` is up to date (`git checkout develop && git pull origin develop`).
2. Run `make release-pr BUMP=<patch|minor|major>` (executes `check`, `run-docker-matrix.sh --profiles all --record`, sequential `run-vmware-matrix.sh --reclone --profiles all --verify-reboot --verify-live`, checks `os-matrix-state.json.asc`).
3. **Human** signs `.agents/knowledge/os-matrix-state.json.asc` via `MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh`, then resumes `.agents/scripts/dev-workflow.sh release-pr --bump <patch|minor|major> --reuse-valid-matrix` (creates `chore/release-v<NEW_VER>` from `origin/develop`, commits `os-matrix-state.json` + `.asc` + `VERSION`/`CHANGELOG.md`, verifies `gatekeeper-main.sh --branch main --commit HEAD`, pushes without `--force`, opens PR `chore/release-v<NEW_VER> -> develop`).
4. After green CI, **Human** performs **Squash & Merge** `chore/release-v<NEW_VER>` into `develop`, then runs `git checkout develop && git pull origin develop && make promote-main` to open/update Release PR `develop -> main` (zero VM/Docker rebuilds). **Human** merges via **Merge Commit**.
5. **Human** pulls `main`, runs `.agents/scripts/release-version.sh --tag`, and pushes `v$(tr -d '[:space:]' < VERSION)` to trigger `.github/workflows/release.yml` (waits `15-min wait_timer` on `environment: release`).
6. Deliver to CD server: `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (or `make cd CD_CONFIG=<path/to/server.conf>`; optional VMware lab CD: `.agents/scripts/run-vmware-matrix.sh --cd`).

### SOP-3: Production Hotfix (`squash`-only `develop` compatible)
1. Branch `hotfix/<fix-name>` from `main`.
2. Implement fix, sync docs, run `make check`, run `8/8` Docker + sequential `8/8` VMware verification.
3. **Human** signs `.agents/knowledge/os-matrix-state.json.asc` (`sign-matrix-state.sh`), bump `patch` version (`release-version.sh --bump patch`), commit `os-matrix-state.json` + `.asc` + `VERSION`/`CHANGELOG.md`.
4. Open PR `hotfix/<fix-name> -> main`; **Human** merges via **Merge Commit** after `Main Branch Gatekeeper` passes.
5. **Human** runs `release-version.sh --tag` on `main` and pushes the signed tag (waits `15-min wait_timer` on `environment: release`).
6. **Backport to `develop`** (compatible with `allowed_merge_methods: ["squash"]` in `governance/ruleset-develop.json`): branch `chore/backport-vX.Y.Z` from `origin/develop`, `git cherry-pick` only the fix commit(s), run `make check`, open PR `chore/backport-vX.Y.Z -> develop`, and merge via **Squash & Merge**.
