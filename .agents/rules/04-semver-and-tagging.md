# Rule: Semantic Versioning and Release Tagging

## 1. Versioning Standard
The project adheres strictly to **Semantic Versioning 2.0.0** (`vMAJOR.MINOR.PATCH`):
- `MAJOR`: Incompatible operational changes or architectural redesigns.
- `MINOR`: New features, support for new OS versions, or non-breaking phase enhancements.
- `PATCH`: Bug fixes, security patches, mirror fixes, and backward-compatible corrections.

## 2. Release Management
- The single source of truth for the active project version is the `VERSION` file in the repository root.
- Every release must update `CHANGELOG.md` following the [Keep a Changelog](https://keepachangelog.com/) standard.
- Git release tags must be annotated and prefixed with `v` (e.g. `v1.0.0`, `v1.1.0`, `v2.0.0`).

## 3. Automation
Use `.agents/scripts/release-version.sh` for all version management:
- Display current version: `.agents/scripts/release-version.sh --current`
- Print next version (no changes): `.agents/scripts/release-version.sh --print-next patch`
- Bump version on `chore/release-v<NEW_VER>`/`develop` (updates only `VERSION` & `CHANGELOG.md` from highest SemVer tag): `.agents/scripts/release-version.sh --bump patch`
- Create annotated tag on `main`: `.agents/scripts/release-version.sh --tag`
