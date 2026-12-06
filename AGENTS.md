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
- Updating or merging into the `main` branch is BLOCKED until both Ubuntu LTS targets pass both `docker_smoke` and `real_host_e2e` (sequential VMware clones) for the active `code_tree_hash`.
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
- Non-interactive agent shells must set `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server"` (unless `GH_CONFIG_DIR` or `GH_TOKEN` is already set); `.agents/scripts/` resolve it dynamically via `resolve_gh_config_dir`.
- Never log into global `~/.config/gh`, never inspect/print `hosts.yml` or `gh auth token`, and never hardcode `/home/<user>` paths.
- Rule definition: [.agents/rules/09-gh-cli-auth.md](.agents/rules/09-gh-cli-auth.md).
