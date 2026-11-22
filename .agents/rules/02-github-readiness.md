# Rule: GitHub Production Standards & Repository Hygiene

## 1. GitHub Standards Checklist
To maintain production-grade open source quality, the repository MUST maintain:
- Automated GitHub Actions CI workflow in `.github/workflows/ci.yml`.
- Automated release workflow in `.github/workflows/release.yml`.
- Standard GitHub issue templates in `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `feature_request.yml`).
- Pull request template in `.github/PULL_REQUEST_TEMPLATE.md`.
- Open source license (`LICENSE`).
- Comprehensive security vulnerability policy (`SECURITY.md`).
- Community contribution guidelines (`CONTRIBUTING.md`).
- `.editorconfig` enforcing UTF-8 and LF line endings.
- `.gitattributes` ensuring Unix LF endings for shell scripts and templates.

## 2. Secrets & Git Hygiene
- The local configuration file `config/server.conf` must NEVER be committed to version control.
- Verify `.gitignore` contains `config/server.conf`, `*.conf` (except `*.conf.example`), `*.log`, and temporary backup directories.
- Run `.agents/scripts/audit-github.sh` to verify complete compliance.
