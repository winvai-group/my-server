# Antigravity / Gemini Workspace Rules

See [AGENTS.md](AGENTS.md) for full operational rules and production invariants.

All agents must follow:
1. Zero Magic Numbers ([.agents/rules/05-zero-magic-numbers.md](.agents/rules/05-zero-magic-numbers.md))
2. Main Branch Gatekeeper across Ubuntu 24.04 & 26.04 LTS targets ([.agents/rules/01-os-matrix-gatekeeper.md](.agents/rules/01-os-matrix-gatekeeper.md))
3. Pre-commit Documentation Sync ([.agents/rules/03-doc-sync-invariant.md](.agents/rules/03-doc-sync-invariant.md))
4. Exact-comment test config generation from `config/server.conf.example` ([.agents/rules/06-test-conf-standard.md](.agents/rules/06-test-conf-standard.md))
5. SemVer and Git tagging ([.agents/rules/04-semver-and-tagging.md](.agents/rules/04-semver-and-tagging.md))
6. GitHub readiness ([.agents/rules/02-github-readiness.md](.agents/rules/02-github-readiness.md))
7. Persistent memory evolution ([.agents/rules/07-agents-evolution.md](.agents/rules/07-agents-evolution.md))
8. Dual-Branch Strategy and Release Governance ([.agents/rules/08-dual-branch-workflow.md](.agents/rules/08-dual-branch-workflow.md))
9. Isolated GitHub CLI Authentication ([.agents/rules/09-gh-cli-auth.md](.agents/rules/09-gh-cli-auth.md))
