## Description
Provide a concise explanation of the changes introduced in this pull request and the problem they solve.

## Target Branch & Type of Change
- [ ] **Integration PR (`worktree/*` -> `develop`)** — Squash & Merge, auto-delete source branch
- [ ] **Release Promotion PR (`develop` -> `main`)** — Merge Commit, requires 8/8 Docker + 8/8 VMware (2 OS × 4 profiles, reboot + live) Gatekeeper PASS
- [ ] **Hotfix PR (`hotfix/*` -> `main`)** — Requires full verification and backport PR into `develop`

### Change Category
- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality or Ubuntu hardening improvement)
- [ ] Hardening enhancement (alignment with CIS / NIST benchmark updates)
- [ ] CI/CD, governance, or documentation update (`README.md`, `README_RU.md`, runbooks)

## Production Invariants & Integration Checklist (`-> develop`)
- [ ] **Zero Magic Numbers**: `.agents/scripts/audit-magic-numbers.sh` passes (zero hardcoded IPs, ports, accounts, passwords).
- [ ] **Documentation Sync**: Both `README.md` and `README_RU.md` updated and synchronized (`.agents/scripts/audit-doc-sync.sh` passes).
- [ ] **Lint & Unit Tests**: `make lint`, `make test`, and `make audit-secrets` pass cleanly.
- [ ] **Ubuntu 24.04 & 26.04 Docker Smoke & Unit Gate** (automated in GitHub Actions `CI Quality Gate`).

## Release Promotion Checklist (`-> main` only)
- [ ] **VMware Sequential E2E Verified** (clean `clone-test-*` VMs, 1 VM at a time, `deploy.sh` + `--verify`):
  - [ ] `ubuntu-24.04` (`clone-test-u2404ser64b`)
  - [ ] `ubuntu-26.04` (`clone-test-u2604ser64b`)
- [ ] **Release Metadata**: `VERSION` and `CHANGELOG.md` updated via `.agents/scripts/release-version.sh`.
- [ ] **Gatekeeper Clearance**: `.agents/scripts/gatekeeper-main.sh --branch main` returns PASS (`8/8 docker_smoke` + `8/8 real_host_e2e`, 2 OS × 4 profiles, reboot + live, for active `code_tree_hash`).
