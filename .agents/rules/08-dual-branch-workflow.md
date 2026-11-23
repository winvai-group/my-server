# Rule: Dual-Branch Strategy, Release Governance & CI/CD Hardening

## 1. Dual-Branch Topology & Architecture

The repository enforces a strict two-tier branch model separating continuous integration from immutable production distribution:

```
[ feat/*, fix/* ] ---> PR/Fast-Forward ---> [ develop ] ---> Gatekeeper (10 OS Targets) ---> [ main ] ---> Tag vX.Y.Z ---> GitHub Release
                                                 |                                               |
                                        CI Quality Gate:                                Immutable Production
                                        - bash -n                                       - Zero Direct Commits
                                        - ShellCheck (0 warnings)                       - 10-OS Gatekeeper
                                        - Unit Tests (138/138 PASS)                     - Force-push Blocked
                                        - Zero Magic Numbers
                                        - Documentation Sync
```

### A. The `develop` Branch (Integration & Pre-Release Line)
- **Role**: Continuous integration line for ongoing feature development, bug fixes, and refactoring.
- **Rules**:
  - Developers branch off `develop`: `feat/<feature-name>` or `fix/<fix-name>`.
  - Merges into `develop` occur via fast-forward or clean PR after passing local quality audits.
  - **CI Gate for `develop`**:
    1. Bash syntax validation (`bash -n` across all `.sh` files).
    2. ShellCheck static analysis with **zero warnings/errors** (`shellcheck -x -e SC1090,SC1091`).
    3. Automated test suite passes completely (`tests/run_tests.sh` = 138/138 checks passed).
    4. Zero Magic Numbers invariant check (`.agents/scripts/audit-magic-numbers.sh`).
    5. Documentation synchronization check (`.agents/scripts/audit-doc-sync.sh`).
    6. GitHub repository standards check (`.agents/scripts/audit-github.sh`).
    7. Comment-preserving configuration generator fidelity check.

### B. The `main` Branch (Production & Distribution Line)
- **Role**: Canonical, immutable, production-ready source of truth.
- **Rules**:
  - **Zero Direct Commits**: Direct commits and force-pushes to `main` are strictly blocked by pre-commit and pre-push hooks.
  - **Promotion Source**: Only code that has passed through `develop` (or verified `hotfix/*` branches) may enter `main`.
  - **10-OS Gatekeeper Invariant**: Merging or pushing to `main` is hard-blocked by `.agents/scripts/gatekeeper-main.sh` and Git hooks unless all 10 OS targets in `.agents/knowledge/os-matrix-state.json` have verified `PASS` status for the active commit.
  - **Consumer Contract**: End users and remote automation deploy directly from tagged releases on `main`.

---

## 2. Semantic Versioning, Tagging & Automated GitHub Releases

### SemVer 2.0.0 Standard
All official releases follow strict Semantic Versioning (`vMAJOR.MINOR.PATCH`):
- **MAJOR**: Breaking configuration schema shifts, deleted CLI flags, or backward-incompatible architecture changes.
- **MINOR**: New OS distribution support, new deployment phases, backward-compatible security enhancements.
- **PATCH**: Bug fixes, ShellCheck optimizations, upstream repository mirror fallbacks, documentation sync.

### Release Governance Artifacts
1. **`VERSION` File**: Contains the raw active version string (e.g., `1.0.0`).
2. **`CHANGELOG.md`**: Follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) formatting (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).
3. **Release Automation Tool**:
   ```bash
   .agents/scripts/release-version.sh --bump <major|minor|patch>
   ```
   *Atomically updates `VERSION`, injects changes into `CHANGELOG.md`, stages, and commits the release preparation in Git.*
4. **Automated GitHub Release Action**:
   - Monitored by `.github/workflows/release.yml`.
   - Automatically triggered whenever an annotated tag `v*.*.*` is pushed to GitHub.
   - Builds `linux-hardening-setup-${VERSION}.tar.gz` and `linux-hardening-setup.tar.gz`.
   - Calculates `SHA-256` checksums into `SHA256SUMS`.
   - Extracts release notes from `CHANGELOG.md` and publishes the GitHub Release page with assets.

---

## 3. Standard Operating Procedures (SOP)

### SOP-1: Daily Development & Feature Delivery
1. Branch from `develop`:
   ```bash
   git checkout develop
   git pull origin develop
   git checkout -b feat/<feature-name>
   ```
2. Implement code adhering to POSIX portability and Google Shell Style Guide standards.
3. Validate locally before committing:
   ```bash
   # Run static linter
   shellcheck -x -e SC1090,SC1091 deploy.sh setup.sh lib/*.sh .agents/scripts/*.sh

   # Run automated unit test suite (138/138 checks)
   tests/run_tests.sh

   # Run repository quality audits
   .agents/scripts/audit-magic-numbers.sh
   .agents/scripts/audit-doc-sync.sh
   .agents/scripts/audit-github.sh
   ```
4. If modifying configuration flags or CLI parameters, stage both code and synchronized documentation (`README.md` & `README_RU.md`).
5. Commit and fast-forward into `develop`:
   ```bash
   git checkout develop
   git merge --ff-only feat/<feature-name>
   git push origin develop
   ```

### SOP-2: Release Promotion (`develop` -> `main`)
When features on `develop` are validated and scheduled for release:
1. Verify cross-distro test matrix status across all 10 target OSs:
   ```bash
   .agents/scripts/gatekeeper-main.sh --summary
   ```
   *(If any targets are pending, run the validation harness and record `PASS` results).*
2. Bump version on `develop`:
   ```bash
   .agents/scripts/release-version.sh --bump <minor|major|patch>
   ```
3. Commit release preparation changes and merge `develop` into `main`:
   ```bash
   git checkout main
   git merge --ff-only develop
   ```
4. Verify Gatekeeper clearance:
   ```bash
   .agents/scripts/gatekeeper-main.sh --branch main
   ```
5. Tag and push release:
   ```bash
   RELEASE_TAG="v$(cat VERSION)"
   git tag -a "${RELEASE_TAG}" -m "Release ${RELEASE_TAG}: Multi-OS production hardening suite"
   git push origin main
   git push origin "${RELEASE_TAG}"
   ```
6. Monitor `.github/workflows/release.yml` on GitHub Actions until the Release assets are published.

### SOP-3: Production Hotfix Workflow
If a critical vulnerability or regression is found in production:
1. Branch directly from `main`:
   ```bash
   git checkout main
   git checkout -b hotfix/<fix-name>
   ```
2. Implement hotfix, update documentation, and verify with tests.
3. Record matrix clearance:
   ```bash
   .agents/scripts/run-os-matrix.sh --target all --record PASS --details "Hotfix verification"
   ```
4. Bump patch version:
   ```bash
   .agents/scripts/release-version.sh --bump patch
   ```
5. Merge into `main` and push with a new patch tag:
   ```bash
   git checkout main
   git merge --ff-only hotfix/<fix-name>
   RELEASE_TAG="v$(cat VERSION)"
   git tag -a "${RELEASE_TAG}" -m "Hotfix release ${RELEASE_TAG}"
   git push origin main
   git push origin "${RELEASE_TAG}"
   ```
6. Backport fix into `develop`:
   ```bash
   git checkout develop
   git merge --ff-only main
   git push origin develop
   ```

---

## 4. Invariant Enforcement & Gatekeepers

- **Git Pre-Commit Hook**: `.agents/hooks/git-hooks/pre-commit` prevents direct commits to `main` and verifies syntax, magic numbers, doc sync, and GitHub standards.
- **Git Pre-Push Hook**: `.agents/hooks/git-hooks/pre-push` blocks force-pushes to `main` and invokes `.agents/scripts/gatekeeper-main.sh` to enforce the 10-OS Matrix Gatekeeper.
- **GitHub Actions CI**: `.github/workflows/ci.yml` validates PRs and pushes to `develop` and `main`.
