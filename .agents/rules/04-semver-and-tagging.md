# Rule: Semantic Versioning and Release Tagging

## 1. Versioning Standard
The project adheres strictly to **Semantic Versioning 2.0.0** (`vMAJOR.MINOR.PATCH`):
- `MAJOR`: Incompatible operational changes or architectural redesigns.
- `MINOR`: New features, support for new OS versions, or non-breaking phase enhancements.
- `PATCH`: Bug fixes, security patches, mirror fixes, and backward-compatible corrections.

## 2. Release Management & `required_signatures`
- The single source of truth for the active project version is the `VERSION` file in the repository root.
- Every release must update `CHANGELOG.md` following the [Keep a Changelog](https://keepachangelog.com/) standard.
- All three GitHub Rulesets (`protect-develop`, `protect-main`, `protect-release-tags`) enforce `required_signatures: true`. Under `Squash & Merge`, GitHub requires all source commits in the PR branch to be signed (`git config --local user.signingkey "<RELEASE_SUB_FPR>!"`, `git config --local commit.gpgsign true`; fingerprints maintained solely in `governance/README.md`).
- Git release tags must be GPG-signed annotated tags prefixed with `v` (e.g. `v1.0.0`, `v1.1.0`, `v2.0.0`).
- `.github/workflows/release.yml` triggers on `tags: ['v*']` with strict SemVer validation (tags containing `-` publish dynamically with `prerelease: true`) and waits for the **15-minute `wait_timer`** on `environment: release` before publishing the immutable GitHub Release.
- Pushing release tags (`git push origin "v$(tr -d '[:space:]' < VERSION)"`) is a **human action** (blocked for agents by `.agents/hooks/pre-tool-check.sh`).

## 3. Automation
Use `.agents/scripts/release-version.sh` for all version management:
- Display current version: `.agents/scripts/release-version.sh --current`
- Print next version (no changes): `.agents/scripts/release-version.sh --print-next patch`
- Bump version on `chore/release-v<NEW_VER>`/`develop` (updates only `VERSION` & `CHANGELOG.md` from highest SemVer tag): `.agents/scripts/release-version.sh --bump patch`
- Create GPG-signed annotated tag on `main` (human pushes tag after): `.agents/scripts/release-version.sh --tag`
