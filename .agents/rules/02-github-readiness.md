# Rule: GitHub Production Standards & Repository Hygiene

## 1. GitHub Standards Checklist
To maintain production-grade open source quality (aligned with `.agents/scripts/audit-github.sh`), the repository MUST maintain:
- Automated GitHub Actions workflows: `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.github/workflows/release.yml`, `.github/workflows/upstream-pins-check.yml`.
- Reusable composite action: `.github/actions/build-and-scan-sbom/action.yml`.
- GitHub security, governance & automation: `.github/CODEOWNERS`, `.github/dependabot.yml`, `.github/release-gpg-pubkey.asc`, `.github/matrix-attestor-pubkey.asc`, `governance/apply-governance.sh`, `governance/ruleset-{main,develop,tags}.json`, `governance/environment-release.json`, `governance/deployment-policy-release-tags.json`, `docs/adr/README.md`.
- Standard GitHub issue templates in `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `feature_request.yml`).
- Pull request template in `.github/PULL_REQUEST_TEMPLATE.md`.
- Open source license (`LICENSE`), code of conduct (`CODE_OF_CONDUCT.md`), security vulnerability policy (`SECURITY.md`), contribution guidelines (`CONTRIBUTING.md`), versioning files (`VERSION`, `CHANGELOG.md`).
- Format & linting standards: `.editorconfig`, `.gitattributes`, `.gitleaks.toml`, `.yamllint.yml`, `.pre-commit-config.yaml`.

## 2. Secrets & Git Hygiene
- The local configuration file `config/server.conf` must NEVER be committed to version control.
- Verify `.gitignore` contains `config/server.conf`, `*.conf` (except `*.conf.example`), `*.log`, and temporary backup directories.
- Run `.agents/scripts/audit-github.sh` to verify complete compliance.
