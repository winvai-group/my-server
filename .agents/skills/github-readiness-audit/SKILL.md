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

2. **Verify Required Files**:
   - Workflows: `.github/workflows/ci.yml`, `.github/workflows/release.yml`
   - Community Templates: `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/PULL_REQUEST_TEMPLATE.md`
   - Legal & Policies: `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`
   - Format Standards: `.editorconfig`, `.gitattributes`, `.gitignore`
   - Versioning: `VERSION`, `CHANGELOG.md`

3. **Check Secret Protection**:
   Ensure no `server.conf` or operational keys are tracked by Git:
   ```bash
   git status --ignored
   ```
