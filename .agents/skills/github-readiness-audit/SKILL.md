---
name: github-readiness-audit
description: >-
  Use this skill to audit the repository for GitHub publication readiness, verifying
  workflows, issue templates, PR template, community licenses, and hygiene.
---

# GitHub Production Readiness Audit

This skill guides the agent in ensuring the repository meets all standards for public GitHub release.

## Procedure

1. **Run GitHub Readiness Audit**:
   ```bash
   .agents/scripts/audit-github.sh
   ```

2. **Verify Required Files (aligned with `.agents/scripts/audit-github.sh`)**:
   - Workflows & Composite Actions: `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.github/workflows/release.yml`, `.github/workflows/upstream-pins-check.yml`, `.github/actions/build-and-scan-sbom/action.yml`
   - GitHub Security, Keys & Automation: `.github/CODEOWNERS`, `.github/dependabot.yml`, `.github/release-gpg-pubkey.asc`, `.github/matrix-attestor-pubkey.asc`
   - Community Templates: `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/PULL_REQUEST_TEMPLATE.md`
   - Governance & ADRs: `governance/apply-governance.sh`, `governance/ruleset-main.json`, `governance/ruleset-develop.json`, `governance/ruleset-tags.json`, `governance/environment-release.json`, `governance/deployment-policy-release-tags.json`, `docs/adr/README.md`
   - Legal, Policies & Linters: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `.editorconfig`, `.gitattributes`, `.gitignore`, `.gitleaks.toml`, `.yamllint.yml`, `.pre-commit-config.yaml`
   - Versioning: `VERSION`, `CHANGELOG.md`

3. **Check Secret Protection**:
   Ensure no `server.conf` or operational keys are tracked by Git:
   ```bash
   git status --ignored
   ```
