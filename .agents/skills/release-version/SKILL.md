---
name: release-version
description: >-
  Use this skill to perform Semantic Versioning bumps, update CHANGELOG.md,
  and create annotated Git release tags (vMAJOR.MINOR.PATCH).
---

# Semantic Versioning & Release Tagging

This skill manages release lifecycle, changelog updates, and git tagging under the dual-branch workflow (`develop` & `main`).

## Prerequisites (`required_signatures`)

All three GitHub Rulesets (`protect-develop`, `protect-main`, `protect-release-tags`) enforce `required_signatures: true` on GitHub Free (Public). Under `Squash & Merge`, GitHub requires all source commits in the PR branch to be signed. Configure the dedicated release signing subkey (fingerprint maintained in `governance/README.md`):

```bash
git config --local user.signingkey "<RELEASE_SUB_FPR>!"
git config --local commit.gpgsign true
```

## Procedure

1. **Check Current Version**:
   ```bash
   .agents/scripts/release-version.sh --current
   ```

2. **Determine Bump Type**:
   - `patch`: Bug fixes, minor adjustments, security patches, documentation updates.
   - `minor`: New hardening phase, new CLI/workflow capability, backward-compatible feature addition.
   - `major`: Breaking changes, architecture overhaul.

3. **Execute Version Bump on `chore/release-v*` / `develop` (without `--tag`)**:
   After Ubuntu 24.04 & 26.04 × 4-profile (`8/8`) Docker + VMware verification passes **and the human operator signs `.agents/knowledge/os-matrix-state.json.asc`** via `MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh`:
   ```bash
   .agents/scripts/release-version.sh --bump patch
   # Or: .agents/scripts/release-version.sh --bump minor
   ```
   (Normally orchestrated via `.agents/scripts/dev-workflow.sh release-pr --bump <type> --reuse-valid-matrix`.) This updates `VERSION` and auto-populates `CHANGELOG.md` from Conventional Commits since the previous highest SemVer tag, then commits on the branch.

4. **Promote `develop -> main` & Tag on `main` (Human Action)**:
   Open Release PR `develop -> main` via `make promote-main`. After `Main Branch Gatekeeper` passes, **human** merges via **Merge Commit**, pulls `main`, creates the GPG-signed annotated tag, and pushes it (tag push is blocked by `pre-tool-check.sh` for agents):
   ```bash
   git checkout main && git pull origin main
   .agents/scripts/release-version.sh --tag
   git push origin "v$(tr -d '[:space:]' < VERSION)"
   ```
   `.github/workflows/release.yml` triggers on `tags: ['v*']` (strict SemVer validation; prerelease tags containing `-` automatically publish with `prerelease: true`), waits for the **15-minute `wait_timer`** on `environment: release`, attaches SBOM/provenance attestations, and publishes an immutable GitHub Release.

5. **Verify Changelog**:
   Inspect `CHANGELOG.md` to ensure the release notes accurately reflect recent commits.
