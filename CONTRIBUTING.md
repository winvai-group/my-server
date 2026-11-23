# Contributing to linux-hardening-setup

Thank you for your interest in contributing to `linux-hardening-setup`!

## Code of Conduct & Production Philosophy
This suite secures production Linux infrastructure. All contributions must adhere to strict production-grade engineering principles:
1. **Zero Magic Numbers**: Never hardcode operational parameters, addresses, or ports. Immutable protocol defaults belong in `lib/constants.sh`; runtime values belong in `config/server.conf`.
2. **Cross-Distro Compatibility**: Changes must function seamlessly across both Debian/Ubuntu and RHEL/Fedora families.
3. **Mandatory Documentation Sync**: Any code or CLI change requires immediate synchronization in both `README.md` (English) and `README_RU.md` (Russian).
4. **Main Branch Gatekeeper**: Code targeting `main` must pass tests on all 10 designated OS targets.

## Development & Branching Workflow (Dual-Branch Model)

The project adheres to a strict **Dual-Branch Strategy (`main` & `develop`)**:

1. **Branching Model**:
   - `develop`: Integration and feature development line.
   - `main`: Canonical, immutable production source. Direct commits and force-pushes are strictly blocked.
   - Feature branches: `feat/<feature-name>` branched from `develop`.
   - Bugfix branches: `fix/<fix-name>` branched from `develop`.
   - Production hotfixes: `hotfix/<fix-name>` branched from `main`.

2. **Local Pre-Commit Verification**:
   Before committing, install hooks and run the quality suite:
   ```bash
   .agents/hooks/install-git-hooks.sh

   # Syntax validation & static analysis
   find . \( -name "*.sh" -o -path "*/.agents/hooks/git-hooks/*" \) -not -path "*/.git/*" -not -name "*.sample" -exec bash -c 'for f; do bash -n "$f" || exit 1; done' _ {} +
   shellcheck -x -e SC1090,SC1091 deploy.sh setup.sh lib/*.sh .agents/scripts/*.sh .agents/hooks/git-hooks/*

   # Automated unit tests (138/138 checks)
   tests/run_tests.sh

   # Quality invariants
   .agents/scripts/audit-magic-numbers.sh
   .agents/scripts/audit-doc-sync.sh
   .agents/scripts/audit-github.sh
   ```

3. **Submitting Changes**:
   - Stage synchronized documentation (`README.md` and `README_RU.md`) whenever flags, variables, or behavior change.
   - Submit a pull request targeting `develop`.
   - Merges into `main` are reserved exclusively for validated releases cleared by `.agents/scripts/gatekeeper-main.sh` across all 10 supported OS targets.
