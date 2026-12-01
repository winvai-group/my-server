# Rule: Dual-Branch Strategy, Worktree Lifecycle & CI/CD Governance

## 1. Dual-Branch Topology & Ephemeral Worktree Flow

The repository maintains **exactly two long-lived branches** (`develop` and `main`) plus short-lived agent worktree branches that are deleted automatically upon PR merge:

```
[ New worktree from origin/develop ]
        |
        v (local: make lint test audit audit-secrets)
[ PR -> develop (Squash & Merge, auto-delete branch) ]
        |---> GitHub CI Gate: Fast Lint + Unit/kcov + Trivy + Ubuntu 24.04 & 26.04 Docker Smoke
        v
[ develop (Integration / Release Candidate) ]
        |
        v (VMware Sequential Matrix: 1 clean clone-test-* VM at a time)
[ 2/2 real_host_e2e PASS + release-version.sh bump ]
        |
        v (PR develop -> main via Merge Commit + Gatekeeper Check)
[ main (Production Immutable) ] ---> Tag vX.Y.Z ---> GitHub Release + SBOM ---> CD (*.conf / clone-dev-*)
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
  - **Ubuntu LTS Dual-Tier Gatekeeper**: Blocked by `.agents/scripts/gatekeeper-main.sh --branch main` unless both Ubuntu LTS targets (`24.04`, `26.04`) record `PASS` in both `docker_smoke` and `real_host_e2e` for the active `code_tree_hash`.

---

## 2. Semantic Versioning, Tagging, Releases & CD

1. Bump version on `develop` (after 2/2 VMware verification):
   ```bash
   .agents/scripts/release-version.sh --bump <major|minor|patch>
   ```
2. Open and merge Release PR `develop -> main` (Merge Commit) once `Main Branch Gatekeeper` passes.
3. Pull `main` and push annotated SemVer tag `vMAJOR.MINOR.PATCH` -> triggers `.github/workflows/release.yml` (tarball + CycloneDX SBOM + `SHA256SUMS` + GitHub Release).
4. Deploy verified production build to any target Content Delivery server (VPS, bare-metal, cloud VM, or local VM) using its `*.conf` file:
   ```bash
   .agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>
   # Or via Makefile: make cd CD_CONFIG=<path/to/server.conf>
   # Optional local VMware lab CD clone: .agents/scripts/run-vmware-matrix.sh --cd
   ```

---

## 3. Standard Operating Procedures (SOP)

### SOP-1: Agent Worktree Task (`-> develop`)
1. Verify worktree is synced with `origin/develop`:
   ```bash
   git fetch origin --prune
   git merge --ff-only origin/develop || git rebase origin/develop
   ```
2. Implement modular changes; synchronize `README.md` & `README_RU.md` if flags/vars/behavior change.
3. Validate locally:
   ```bash
   make lint test audit audit-secrets
   ```
4. Push worktree branch to `origin`, open PR targeting `develop`, wait for CI green, **Squash & Merge** (branch auto-deleted), then prune local worktree via `make worktree-clean`.

### SOP-2: Staging Verification & Release Promotion (`develop -> main -> CD`)
1. Ensure local `develop` is up to date (`git checkout develop && git pull origin develop`).
2. Record Ubuntu 24.04 & 26.04 Docker status (`run-docker-matrix.sh --record` or from CI validation) and run sequential real-VM verification (1 clean `clone-test-*` VM at a time):
   ```bash
   .agents/scripts/run-vmware-matrix.sh --reclone
   ```
3. Bump SemVer on `develop` (`release-version.sh --bump <type>`), push `develop`, open PR `develop -> main`, verify `gatekeeper-main.sh --branch main`, and merge via **Merge Commit**.
4. Tag `main` (`v$(cat VERSION)`) and push tag to trigger `.github/workflows/release.yml`.
5. Deliver to CD server: `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (or `make cd CD_CONFIG=<path/to/server.conf>`; optional VMware lab CD: `.agents/scripts/run-vmware-matrix.sh --cd`).

### SOP-3: Production Hotfix
1. Branch `hotfix/<fix-name>` from `main`.
2. Implement fix, sync docs, run `make lint test audit audit-secrets`, verify Docker + VMware targets, and bump patch version.
3. Merge PR `hotfix/<fix-name> -> main` (Merge Commit), tag `vX.Y.Z`, and open backport PR `main -> develop`.
