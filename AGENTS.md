# Agent Operational Rules & Production Invariants

This project (`linux-hardening-setup`) operates under strict production engineering standards.
All agents, scripts, and workflows MUST adhere to the following mandatory invariants:

## 1. Zero Magic Numbers & Configuration Invariant
- Absolute prohibition of hardcoded IPs, domains, usernames, configurable ports, or secrets.
- Baseline protocol constants are strictly declared in `lib/constants.sh`.
- All operational and environment parameters MUST be loaded from `config/server.conf`.
- Rule definition: [.agents/rules/05-zero-magic-numbers.md](.agents/rules/05-zero-magic-numbers.md).
- Automated audit: `.agents/scripts/audit-magic-numbers.sh`.

## 2. Main Branch Gatekeeper (Ubuntu 24.04 & 26.04 LTS — Docker + VMware)
- Supported OS targets (exclusively 2 Ubuntu LTS releases): `ubuntu-24.04`, `ubuntu-26.04`.
- Updating or merging into the `main` branch is BLOCKED until both Ubuntu LTS targets × all 4 required profiles (`8/8`) pass both `docker_smoke` and `real_host_e2e` (sequential VMware clones, `verify_reboot=true`, `verify_live=true`) with a valid detached GPG attestation signature (`.agents/knowledge/os-matrix-state.json.asc`) for the active `code_tree_hash`.
- Rule definition: [.agents/rules/01-os-matrix-gatekeeper.md](.agents/rules/01-os-matrix-gatekeeper.md).
- Gatekeeper tool: `.agents/scripts/gatekeeper-main.sh`.

## 3. Mandatory Documentation Synchronization
- Both `README.md` (English) and `README_RU.md` (Russian) must be updated BEFORE any git commit that changes CLI flags, configuration variables, or behavior.
- Rule definition: [.agents/rules/03-doc-sync-invariant.md](.agents/rules/03-doc-sync-invariant.md).
- Automated audit: `.agents/scripts/audit-doc-sync.sh`.

## 4. Test Configuration Generation Standard
- Test `.conf` files MUST be generated from `config/server.conf.example` preserving 100% of all comment lines, headers, and formatting.
- Rule definition: [.agents/rules/06-test-conf-standard.md](.agents/rules/06-test-conf-standard.md).
- Generator tool: `.agents/scripts/generate-test-conf.sh`.

## 5. Semantic Versioning & GitHub Readiness
- Versioning follows SemVer 2.0.0 (`vMAJOR.MINOR.PATCH`).
- Managed via: `.agents/scripts/release-version.sh`.
- GitHub production standards enforced via: `.agents/scripts/audit-github.sh`.

## 6. Continuous Agent Evolution & Persistent Memory
- Record all observed OS quirks and edge cases in `.agents/knowledge/distro-quirks.md`.
- Updater tool: `.agents/scripts/update-agent-memory.sh`.

## 7. Dual-Branch Strategy & Release Governance
- Strict branch separation: `develop` for integration/pre-release and `main` for immutable production.
- Zero direct commits or force-pushes permitted on `main`.
- Merging into `main` is strictly gated by the Ubuntu LTS (24.04 & 26.04) Dual-Tier Gatekeeper.
- Semantic Versioning 2.0.0 (`vMAJOR.MINOR.PATCH`) and annotated release tags.
- Automated GitHub release distribution with SHA-256 checksums.
- Rule definition: [.agents/rules/08-dual-branch-workflow.md](.agents/rules/08-dual-branch-workflow.md).

## 8. Isolated GitHub CLI (`gh`) Authentication Profiles
- Non-interactive agent shells should set `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"` when using optional isolated per-repository profiles (unless `GH_CONFIG_DIR` or `GH_TOKEN` is already set); `.agents/scripts/` resolve it dynamically via `resolve_gh_config_dir`.
- Never log into global `~/.config/gh`, never inspect/print `hosts.yml` or `gh auth token`, and never hardcode `/home/<user>` paths.
- Rule definition: [.agents/rules/09-gh-cli-auth.md](.agents/rules/09-gh-cli-auth.md).

## 9. Agent vs. Human Execution Boundaries (`pre-tool-check.sh`)
All three GitHub Rulesets (`protect-develop`, `protect-main`, `protect-release-tags`) enforce `required_signatures: true` on GitHub Free (Public). Under `Squash & Merge`, GitHub requires all source commits in the PR branch to be signed. Subkey fingerprints are maintained solely in `governance/README.md`.

| Stage | Owner | Command / Action | Hook / Policy Constraint |
| :--- | :--- | :--- | :--- |
| Start task | Agent | `make worktree-new BRANCH=feat/<name>` | Autonomous; installs hooks |
| Local quality gate | Agent | `make check` | `doctor` (10 tools) + lint + test + audits + `sync-docs` + `gitleaks` + `trivy` (`zizmor` runs in CI) |
| Open/update PR -> `develop` | Agent | `make pr-develop` | Do **not** run manual `git push --force-with-lease` (blocked by `pre-tool-check.sh`) |
| Squash & Merge PR -> `develop` | **Human** (or `pr-develop --auto-squash`) | GitHub UI / auto-merge | Direct `gh pr merge` blocked by `pre-tool-check.sh` |
| Prune merged worktree | Agent | `make worktree-prune` | `make worktree-clean` is dry-run only |
| Matrix verification (8/8) | Agent / Human | `run-docker-matrix.sh --profiles all --record` + `run-vmware-matrix.sh --reclone --profiles all --verify-reboot --verify-live` | Sequential, 1 VM at a time |
| Matrix attestation (`.asc`) | **Human** | `MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh` | Private subkey kept out of CI/agent; `sign-matrix-state.sh` blocked in CI |
| Release-prep PR -> `develop` | Agent | `.agents/scripts/dev-workflow.sh release-pr --bump <type> --reuse-valid-matrix` | Commits `os-matrix-state.json` + `.asc` + `VERSION` + `CHANGELOG.md` |
| Squash & Merge `chore/release-v*` -> `develop` | **Human** | GitHub UI | Direct `gh pr merge` blocked by `pre-tool-check.sh` |
| Open Release PR `develop` -> `main` | Agent | `git checkout develop && git pull origin develop && make promote-main` | Zero rebuilds; verifies `gatekeeper-main.sh` |
| Merge Commit `develop` -> `main` | **Human** | GitHub UI (**Merge Commit**) | Preserves ancestry per `protect-main` |
| Sign & push tag `vX.Y.Z` | **Human** | `git checkout main && git pull origin main && .agents/scripts/release-version.sh --tag && git push origin "v$(tr -d '[:space:]' < VERSION)"` | Release subkey + `TAG` guard in `pre-tool-check.sh` |
| Publish GitHub Release | GitHub Actions (`release.yml`) | Automatic after `15-min wait_timer` (`environment: release`) | `immutable-releases` + SLSA/SBOM attestations |
| CD deploy | Human (or Agent on explicit request) | `make cd CD_CONFIG=<path>` + `make verify-live CD_CONFIG=<path>` | Requires private git-ignored `*.conf` |

Additional `pre-tool-check.sh` restrictions: no `eval`, `bash -c`/`sh -c`, `--no-verify`, `--skip-gatekeeper`, `ALLOW_MAIN_COMMIT=`, `RELEASE_ALLOW_NON_MAIN_TAG=`, `gh auth token`, deleting `os-matrix-state.json*`/`matrix-attestor-pubkey.asc`, deleting protected branches (`main`/`develop`), reading `config/*.conf`, `hosts.yml`, `*.pem`, `*.key`, `id_ed25519`, `id_rsa`, `id_ecdsa`, or `id_dsa`, or editing `.agents/knowledge/os-matrix-state.json*`, `matrix-profiles.json`, `matrix-attestor-pubkey.asc`, `.agents/hooks/`, or `.agents/rules/` without explicit human policy approval.
