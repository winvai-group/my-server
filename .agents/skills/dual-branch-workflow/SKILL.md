---
name: dual-branch-workflow
description: >-
  Use this skill to execute the dual-branch workflow (develop & main), handle feature delivery,
  perform release promotion with the 10-OS gatekeeper, and manage production hotfixes.
---

# Dual-Branch Strategy & Release Governance

This skill codifies the day-to-day Git operations, release governance, and hotfix handling for `linux-hardening-setup`.

## Branch Architecture

- **`develop`**: Integration and active development line. All feature (`feat/*`) and bugfix (`fix/*`) branches merge here via PR or fast-forward after passing local CI gates.
- **`main`**: Production release line. Zero direct commits or force-pushes allowed. Merges are gated by 10/10 PASS status across all supported OS targets.

---

## Standard Operating Procedures (SOP)

### SOP-1: Daily Feature Development & Delivery
1. Ensure working directory is clean and checkout latest `develop`:
   ```bash
   git checkout develop
   git pull origin develop
   git checkout -b feat/<feature-name>
   ```
2. Implement changes following modular decomposition standards.
3. Validate locally:
   ```bash
   shellcheck -x -e SC1090,SC1091 deploy.sh setup.sh lib/*.sh .agents/scripts/*.sh
   tests/run_tests.sh
   .agents/scripts/audit-magic-numbers.sh
   .agents/scripts/audit-doc-sync.sh
   .agents/scripts/audit-github.sh
   ```
4. Merge into `develop`:
   ```bash
   git checkout develop
   git merge --ff-only feat/<feature-name>
   git push origin develop
   ```

### SOP-2: Release Promotion (`develop` -> `main`)
1. Verify 10-OS test matrix clearance:
   ```bash
   .agents/scripts/gatekeeper-main.sh --summary
   ```
2. Bump SemVer on `develop`:
   ```bash
   .agents/scripts/release-version.sh --bump <minor|major|patch>
   ```
3. Merge `develop` into `main`:
   ```bash
   git checkout main
   git merge --ff-only develop
   ```
4. Confirm Gatekeeper clearance:
   ```bash
   .agents/scripts/gatekeeper-main.sh --branch main
   ```
5. Tag and publish release:
   ```bash
   RELEASE_TAG="v$(cat VERSION)"
   git tag -a "${RELEASE_TAG}" -m "Release ${RELEASE_TAG}: Multi-OS production hardening suite"
   git push origin main
   git push origin "${RELEASE_TAG}"
   ```

### SOP-3: Production Hotfix Workflow
1. Branch directly from `main`:
   ```bash
   git checkout main
   git checkout -b hotfix/<fix-name>
   ```
2. Implement fix, update documentation, and verify tests.
3. Record matrix clearance:
   ```bash
   .agents/scripts/run-os-matrix.sh --target all --record PASS --details "Hotfix verification"
   ```
4. Bump patch version:
   ```bash
   .agents/scripts/release-version.sh --bump patch
   ```
5. Merge into `main` and tag:
   ```bash
   git checkout main
   git merge --ff-only hotfix/<fix-name>
   RELEASE_TAG="v$(cat VERSION)"
   git tag -a "${RELEASE_TAG}" -m "Hotfix release ${RELEASE_TAG}"
   git push origin main
   git push origin "${RELEASE_TAG}"
   ```
6. Backport into `develop`:
   ```bash
   git checkout develop
   git merge --ff-only main
   git push origin develop
   ```
