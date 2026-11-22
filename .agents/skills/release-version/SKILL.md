---
name: release-version
description: >-
  Use this skill to perform Semantic Versioning bumps, update CHANGELOG.md,
  and create annotated Git release tags (vMAJOR.MINOR.PATCH).
---

# Semantic Versioning & Release Tagging

This skill manages release lifecycle, changelog updates, and git tagging.

## Procedure

1. **Check Current Version**:
   ```bash
   .agents/scripts/release-version.sh --current
   ```

2. **Determine Bump Type**:
   - `patch`: Bug fixes, minor adjustments, mirror updates.
   - `minor`: New distro support, new hardening phase, feature addition.
   - `major`: Breaking changes, architecture overhaul.

3. **Execute Version Bump & Tag**:
   ```bash
   # Bump patch version and tag:
   .agents/scripts/release-version.sh --bump patch --tag

   # Or bump minor version:
   .agents/scripts/release-version.sh --bump minor --tag
   ```

4. **Verify Changelog**:
   Inspect `CHANGELOG.md` to ensure the release notes accurately reflect recent commits.
