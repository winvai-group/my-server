# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
