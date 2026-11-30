# 0002. Tiered CI/CD & Supply-Chain Architecture

- **Status**: Accepted
- **Date**: 2026-11-28

## Context
The repository is a modular Bash infrastructure-provisioning CLI rather than a hosted web service or Kubernetes microservice. Applying SaaS/K8s patterns (application Dockerfiles, `/health` HTTP endpoints, Prometheus/OpenTelemetry collectors, Terraform clusters, ArgoCD) would introduce unnecessary complexity without operational value. At the same time, because the scripts execute as `root` on production Linux hosts, CI/CD must enforce strict DevSecOps, supply-chain pinning, and fail-fast validation.

## Decision
Adopt **Tier 2 (Production / Team)** SDLC standards combined with **selective Tier 3** matrix and supply-chain controls:
1. **Fail-Fast Staged CI** (`.github/workflows/ci.yml`): run lightweight syntax/lint/audit gates (`bash -n`, `shellcheck`, `shfmt`, `yamllint`, `actionlint`, Gitleaks, Zero Magic Numbers, Doc Sync) before heavier test coverage (`kcov`), Trivy scans, and the Ubuntu 24.04 & 26.04 Docker matrix.
2. **Immutable Pinning & Least Privilege**: pin all GitHub Actions by commit SHA, pin helper tool container images, declare minimal `permissions:`, and enable `concurrency:` cancellation.
3. **Supply-Chain Release Integrity** (`.github/workflows/release.yml`): verify tag-to-`VERSION` alignment, publish `tar.gz` + `SHA256SUMS` + CycloneDX SBOM, and generate GitHub build provenance attestations when running on public repositories.
4. **Opt-in Staging Verification** (`.github/workflows/staging-verify.yml`): provide a manual `workflow_dispatch` workflow bound to GitHub Environment `staging` secrets for remote `--dry-run` / `--verify` checks without storing operational hosts or keys in the repository.

## Consequences
- **Positive**: Fast PR feedback, tamper-resistant CI/release artifacts, zero hardcoded secrets, and right-sized automation without web/K8s bloat.
- **Trade-off**: Maintainers must periodically merge Dependabot updates for SHA-pinned GitHub Actions and pre-commit hooks.
