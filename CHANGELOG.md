# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.7.0] - 2027-01-02

### Fixed
- fix(remediation): implement audit fixes WP-01..WP-12 and align docs (#84)

### Documentation
- docs: standardize public documentation and rename colocated-containers profile (#85)

### Other
- test(matrix): pass vmware-lab.conf.example explicitly in dry-run tests (#86)

## [2.6.1] - 2026-12-31

### Fixed
- fix(cicd): invoke dev-workflow.sh directly for --reuse-valid-matrix (#78)
- fix(cicd): unify CI/CD architecture, matrix attestation flow, and docs (#77)

## [2.6.0] - 2026-12-30

### Features
- feat(security): harden static auditors & add zizmor v1.34.0 (WP-3) (#71)

### Fixed
- fix(governance): restore aquasecurity/setup-trivy@* transitive allowlist entry (#73)
- fix(cicd): isolate release advisory token & split SARIF upload jobs (WP-2) (#70)

### Documentation
- docs(rules): remove decommissioned staging/bootstrap refs from rules 08 & 09 (#74)

### Chore & Maintenance
- chore(governance): remove staging-verify.yml, legacy scripts & unused setup-trivy allowlist (WP-1) (#69)

### Other
- test(coverage): expand kcov per-module floors to 15 modules & add phase1_iam tests (WP-4) (#72)

## [2.5.0] - 2026-12-29

### Features
- feat(governance): add fail-closed read-back verification, --prune-env-policies & stricter audit-github (PR-4) (#62)
- feat(runtime): verify rollback SHA-256/NEW cleanup & harden deploy.sh bundle/tmp (PR-3) (#61)
- feat(supply-chain): add real dnscrypt-proxy CVE/advisory gate & composite SBOM action (PR-2) (#60)

### Fixed
- fix(tests): remove hardcoded project SemVer literals & add regression guard (#64)
- fix(cicd): harden main-gatekeeper worktree, upstream pin drift & codeql concurrency (PR-1) (#59)

### Chore & Maintenance
- chore(ci): enforce key-only non-root sudo_nopasswd in staging-verify.yml (PR-B) (#66)

### Other
- test(coverage): add CLI/unit tests & raise kcov CI gate to 60% (PR-A) (#65)
- test(coverage): add deep CLI/config tests (kcov 51.7%), fix validator gaps & update supply-chain docs (PR-5) (#63)

## [2.4.0] - 2026-12-28

### Features
- feat(security): complete enterprise audit remediation (WP-1..WP-12), WP-10 subkeys & dnscrypt-proxy 2.1.22 (#55)

## [2.3.0] - 2026-12-27

### Features
- feat(matrix): implement 2x4 multi-profile verification matrix, schema v2 gatekeeper & manifest (#52)

## [2.2.4] - 2026-12-26

### Security
- chore(security): harden enterprise CI/CD, governance, GPG checks, and reproducible SBOM (#48)

## [2.2.3] - 2026-12-26

### Fixed
- fix(cicd): harden tag signatures, release determinism, SARIF guards, staging, and governance (#45)
- fix(cicd): harden gitleaks, rulesets, immutable releases, and action pins (#44)
- fix(ci): run unit-tests-and-coverage on ubuntu-26.04 with native kcov (#42)
- fix(ci): run unit-tests-and-coverage on ubuntu-24.04 with Docker kcov fallback (#42)
- fix(ci): resolve PR #42 CodeQL, Trivy allowlist, and kcov runner failures (#42)

### Chore & Maintenance
- chore(governance): add Dependency Review to branch ruleset templates (#43)
- chore(ci): harden GitHub Actions workflows and add governance rulesets (#42)

## [2.2.2] - 2026-12-24

### Fixed
- fix(release): fetch annotated tag object before git verify-tag (#39)

## [2.2.1] - 2026-12-24

### Fixed
- fix(release): remove invalid --depth=0 from git fetch origin main (#36)

## [2.2.0] - 2026-12-24

### Features
- feat(security): remediate M1-M4/A1-A4 hardening gaps and add live/reboot VMware verification (#23)
- feat(nginx): add ENABLE_HOST_NGINX toggle for container-proxy hosts (#19)

### Fixed
- fix(gatekeeper): verify ancestor commit and identical code_tree_hash (#30)
- fix(vmware): avoid UFW LIMIT self-lockout during vm_wait_ssh polling (#29)
- fix(vmware,backup): pin host keys, redirect vmrun stdin, preserve symlink backups (#28)
- fix(remediation): corporate production-grade hardening (P0/P1/P2) (#26)

### Documentation
- docs(colocated): document Docker and Supabase Stack container hosting profile (#24)

### Chore & Maintenance
- chore(agents): document and auto-resolve isolated GH_CONFIG_DIR profiles (#20)

### Other
- chore(deps)(deps): bump https://github.com/koalaman/shellcheck-precommit (#22)
- chore(deps)(deps): bump softprops/action-gh-release from 3.0.4 to 3.0.6 (#25)

## [2.1.0] - 2026-12-02

### Features
- feat(ci,cd,docs): complete v2.x remediation pass, workflow automation, and zero-edit repeat CD (#16)

### Fixed
- fix(ssh): verify SSH protocol banner during port probing to prevent NAT proxy false positives (#17)
- fix(release): allow "chore(matrix):" in commit message filtering for changelog generation

## [2.0.0] - 2026-12-01

### Changed (Breaking)
- **Ubuntu LTS Exclusivity**: Focused hardening and verification exclusively on **Ubuntu 24.04 LTS** and **Ubuntu 26.04 LTS**, removing legacy RHEL/Fedora/Debian/Ubuntu 22.04 code paths (`#4`).
- **Dual-Branch Governance & Gatekeeper**: Standardized `develop` -> `main` release governance with dual-tier (`docker_smoke` + sequential VMware `real_host_e2e`) `code_tree_hash` enforcement (`#2`, `#3`, `#5`).

### Added
- **Server-Agnostic Continuous Delivery (CD)**: Added `.agents/scripts/run-cd-deploy.sh` (`make cd CD_CONFIG=<path/to/server.conf>`, `make cd-dry-run`) to deploy verified releases to any VPS, bare-metal, cloud VM, or local VM via standard `*.conf` files (`#7`).
- **Sudo Anti-Lockout Safeguard & Pre-Hashed Password**: Added optional `TARGET_ADMIN_PASSWORD_HASH` (`$6$`/`$y$`) applied via `chpasswd -e`, plus `ensure_sudo_anti_lockout()` guarding against `L`/`LK`/`NP` password status when `ALLOW_PASSWORDLESS_SUDO="false"` (`#7`).
- **Tier-2 SDLC & Release Pipeline**: Added GitHub Actions release packaging with CycloneDX SBOM, `SHA256SUMS`, Trivy, `actionlint`, `yamllint`, and `Makefile` DX targets (`#1`, `#2`).

### Security & Fixed
- **Production Hardening Audit Fixes**: Replaced weak defaults and resolved audit findings across IAM, SSH, Nginx, DoH bootstrap, verification checks, and template rendering (`#6`).
- **Multi-Domain HTTP-to-HTTPS Redirect**: Updated `templates/nginx/site-http.conf.template` to redirect matched domains via `https://$host$request_uri` while dropping unknown `Host` headers (`return 444`) (`#7`).
- **CI & VMware Verification Reliability**: Synced all 8 container-safe test modules in `.github/workflows/ci.yml`, isolated CD dry-run validation for `kcov` compatibility, and preserved `sudo_password` escalation during VMware `--verify` (`#7`, `#8`).

## [1.1.0] - 2026-11-23

### Added
- **Gitleaks Secret Scanning**: Automated pre-commit and CI credential leakage detection with `.gitleaks.toml` configuration and `.agents/scripts/audit-secrets.sh`.
- **Dependabot Integration**: Automated dependency updates for GitHub Actions workflows via `.github/dependabot.yml`.
- **Dynamic File Auditing**: Upgraded `.agents/scripts/audit-magic-numbers.sh` to dynamically audit all repository files via `git ls-files`.
- **Containerized 10-OS Matrix CI & Local Runner**: Parallel smoke validation across 10 official Linux distributions (`ubuntu:22.04`, `ubuntu:24.04`, `ubuntu:rolling`, `debian:11-slim`, `debian:12-slim`, `debian:testing-slim`, `almalinux:9`, `almalinux:10-kitten`, `quay.io/centos/centos:stream9`, `fedora:latest`) via `.agents/scripts/run-docker-matrix.sh` and GitHub Actions.
- **Automated Code Formatting**: Enforced Google Shell Style Guide standards via `shfmt` (`-i 4 -ci -bn -sr`) with `.agents/scripts/format-code.sh` (`--check` / `--fix`).
- **Test Coverage Metrics**: Added `.agents/scripts/run-coverage.sh` generating line coverage metrics via `kcov`.
- **Documentation Synchronization Engine**: Automated configuration parameter verification across documentation via `.agents/scripts/sync-docs.sh`.
- **Branch Protection Automation**: Codified GitHub branch protection rules via `.agents/scripts/configure-branch-protection.sh`.

### Fixed
- Hermetic test execution for dry-run CLI tests without requiring pre-existing host SSH keys.
- Corrected command substitution heredoc formatting in `configure-branch-protection.sh` for multi-version `shfmt` compatibility.

## [1.0.0] - 2026-11-22

### Added
- Complete `.agents` automation directory for production support.
- Cross-distro support for Debian/Ubuntu (Ubuntu 22.04/24.04/26.04, Debian 11/12/13) and RHEL/Fedora (AlmaLinux 9/10.2, CentOS Stream 9, Fedora 45).
- Main branch gatekeeper (`.agents/scripts/gatekeeper-main.sh`).
- Zero Magic Numbers scanner (`.agents/scripts/audit-magic-numbers.sh`).
- Documentation synchronization auditor (`.agents/scripts/audit-doc-sync.sh`).
- Comment-preserving configuration generator (`.agents/scripts/generate-test-conf.sh`).
- GitHub production readiness suite (`.github/workflows/ci.yml`, issue and PR templates).
- Semantic versioning tool (`.agents/scripts/release-version.sh`).
- Knowledge base and memory updater for Linux distro quirks.
