# 0002. Tiered CI/CD & Supply-Chain Architecture

- **Status**: Accepted
- **Date**: 2026-11-28

## Context
The repository is a modular Bash infrastructure-provisioning CLI rather than a hosted web service or Kubernetes microservice. Applying SaaS/K8s patterns (application Dockerfiles, `/health` HTTP endpoints, Prometheus/OpenTelemetry collectors, Terraform clusters, ArgoCD) would introduce unnecessary complexity without operational value. At the same time, because the scripts execute as `root` on production Linux hosts, CI/CD must enforce strict DevSecOps, supply-chain pinning, and fail-fast validation.

## Decision
Adopt **Tier 2 (Production / Team)** SDLC standards combined with **selective Tier 3** matrix and supply-chain controls:
1. **Fail-Fast Staged CI** (`.github/workflows/ci.yml`): run lightweight syntax/lint/audit gates (`bash -n`, `shellcheck`, `shfmt`, `ruff`, `yamllint`, `actionlint`, `zizmor`, Gitleaks, Zero Magic Numbers, Doc Sync) before heavier test coverage (`kcov`), Trivy scans, and the Ubuntu 24.04 & 26.04 Docker matrix.
2. **Immutable Pinning & Least Privilege**: pin all GitHub Actions by commit SHA, pin helper tool container images, declare minimal `permissions:`, and enable `concurrency:` cancellation.
3. **Supply-Chain Release Integrity** (`.github/workflows/release.yml`): verify tag-to-`VERSION` alignment, publish `tar.gz` + `SHA256SUMS` + CycloneDX SBOM, and generate GitHub build provenance attestations when running on public repositories.
4. **Opt-in Staging Verification — Decommissioned (`2026-12-29`):** `.github/workflows/staging-verify.yml` and GitHub Environment `staging` were removed (along with `.agents/scripts/bootstrap-github.sh` and `.agents/scripts/configure-branch-protection.sh`) because no external cloud Staging VPS is used; real-host verification is performed via sequential Ubuntu 24.04 & 26.04 VMware E2E clones with detached GPG attestation and local `run-cd-deploy.sh` / `verify-live-server.sh`.

## Consequences
- **Positive**: Fast PR feedback, tamper-resistant CI/release artifacts, zero hardcoded secrets, and right-sized automation without web/K8s bloat.
- **Trade-off**: Maintainers must periodically merge Dependabot updates for SHA-pinned GitHub Actions and pre-commit hooks, and act on `.github/workflows/upstream-pins-check.yml` reports for non-Dependabot pins (`ACTIONLINT_*`, `RUFF_*`, `ZIZMOR_*`, `DNSCRYPT_*`, and container `@sha256:` digests).
- **OS Package (`apt-get`) Pinning Policy (L-4)**: System `.deb` packages installed inside Ubuntu CI jobs (`shellcheck`, `shfmt`, `yamllint`, `kcov`, `git`, `jq`, `python3`) are intentionally **not** pinned to exact patch versions because Ubuntu archive mirrors routinely delete superseded `.deb` revisions on security updates, which breaks CI builds deterministically. Reproducibility of the base environment is enforced via `@sha256:` container image digests and SHA-256 checksum verification of directly downloaded binaries (`actionlint`, `ruff`, `zizmor`, `dnscrypt-proxy`).
