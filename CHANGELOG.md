# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
