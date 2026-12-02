---
name: release-version
description: >-
  Use this skill to perform Semantic Versioning bumps, update CHANGELOG.md,
  and create annotated Git release tags (vMAJOR.MINOR.PATCH).
---

# Semantic Versioning & Release Tagging

This skill manages release lifecycle, changelog updates, and git tagging under the dual-branch workflow (`develop` & `main`).

## Procedure

1. **Check Current Version**:
   ```bash
   .agents/scripts/release-version.sh --current
   ```

2. **Determine Bump Type**:
   - `patch`: Bug fixes, minor adjustments, security patches, documentation updates.
   - `minor`: New hardening phase, new CLI/workflow capability, backward-compatible feature addition.
   - `major`: Breaking changes, architecture overhaul.

3. **Execute Version Bump on `develop` (without `--tag`)**:
   After Ubuntu 24.04 & 26.04 Docker + VMware Gatekeeper verification passes on `develop`:
   ```bash
   .agents/scripts/release-version.sh --bump patch
   # Or: .agents/scripts/release-version.sh --bump minor
   ```
   This updates `VERSION` and auto-populates `CHANGELOG.md` from Conventional Commits since the previous tag, then commits on `develop`.

4. **Promote `develop -> main` & Tag on `main`**:
   Open and merge the Release PR `develop -> main` (Merge Commit) once `gatekeeper-main.sh --branch main` passes.
   Then pull `main` and create the annotated release tag on `main`:
   ```bash
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"
   ```

5. **Verify Changelog**:
   Inspect `CHANGELOG.md` to ensure the release notes accurately reflect recent commits.
