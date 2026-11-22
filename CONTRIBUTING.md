# Contributing to linux-hardening-setup

Thank you for your interest in contributing to `linux-hardening-setup`!

## Code of Conduct & Production Philosophy
This suite secures production Linux infrastructure. All contributions must adhere to strict production-grade engineering principles:
1. **Zero Magic Numbers**: Never hardcode operational parameters, addresses, or ports. Immutable protocol defaults belong in `lib/constants.sh`; runtime values belong in `config/server.conf`.
2. **Cross-Distro Compatibility**: Changes must function seamlessly across both Debian/Ubuntu and RHEL/Fedora families.
3. **Mandatory Documentation Sync**: Any code or CLI change requires immediate synchronization in both `README.md` (English) and `README_RU.md` (Russian).
4. **Main Branch Gatekeeper**: Code targeting `main` must pass tests on all 10 designated OS targets.

## Development Workflow
1. Fork and create a topic branch from `develop`.
2. Follow modular decomposition standards: keep individual modules cohesive and below ~300 lines.
3. Run local quality audits:
   ```bash
   .agents/scripts/audit-magic-numbers.sh
   .agents/scripts/audit-doc-sync.sh
   .agents/scripts/audit-github.sh
   ```
4. Install local Git pre-commit hooks:
   ```bash
   .agents/hooks/install-git-hooks.sh
   ```
5. Submit a pull request targeting the `develop` branch.
