## Description
Provide a concise explanation of the changes introduced in this pull request and the problem they solve.

## Target Branch & Type of Change
- [ ] **Integration PR (`worktree/*` -> `develop`)** — Squash & Merge, auto-delete source branch
- [ ] **Release Promotion PR (`develop` -> `main`)** — Merge Commit, requires 8/8 Docker + 8/8 VMware Gatekeeper PASS
- [ ] **Hotfix PR (`hotfix/*` -> `main`)** — Requires full verification and backport PR into `develop`

### Change Category
- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality or OS support)
- [ ] Hardening enhancement (alignment with CIS / NIST benchmark updates)
- [ ] CI/CD, governance, or documentation update (`README.md`, `README_RU.md`, runbooks)

## Production Invariants & Integration Checklist (`-> develop`)
- [ ] **Zero Magic Numbers**: `.agents/scripts/audit-magic-numbers.sh` passes (zero hardcoded IPs, ports, accounts, passwords).
- [ ] **Documentation Sync**: Both `README.md` and `README_RU.md` updated and synchronized (`.agents/scripts/audit-doc-sync.sh` passes).
- [ ] **Lint & Unit Tests**: `make lint`, `make test`, and `make audit-secrets` pass cleanly.
- [ ] **8-OS Docker Smoke & Unit Gate** (automated in GitHub Actions `CI Quality Gate`).

## Release Promotion Checklist (`-> main` only)
- [ ] **VMware Sequential E2E Verified** (clean `clone-test-*` VMs, 1 VM at a time, `deploy.sh` + `--verify`):
  - [ ] `ubuntu-24.04` (`clone-test-u2404ser64b`)
  - [ ] `ubuntu-26.04` (`clone-test-u2604ser64b`)
  - [ ] `debian-13` (`clone-test-d138ser64b`)
  - [ ] `almalinux-9` (`clone-test-al99ser64b`)
  - [ ] `almalinux-10.3` (`clone-test-al103ser64b`)
  - [ ] `centos-9-stream` (`clone-test-cos9ser64b`)
  - [ ] `centos-10-stream` (`clone-test-cos10ser64b`)
  - [ ] `fedora-45` (`clone-test-f45ser64b`)
- [ ] **Release Metadata**: `VERSION` and `CHANGELOG.md` updated via `.agents/scripts/release-version.sh`.
- [ ] **Gatekeeper Clearance**: `.agents/scripts/gatekeeper-main.sh --branch main` returns PASS (`8/8 docker_smoke` + `8/8 real_host_e2e` for active `code_tree_hash`).
