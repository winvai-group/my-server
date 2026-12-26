# Repository Governance Templates (GitHub Free / Public — Solo Maintainer)

These declarative payloads implement the **A(1) + B(1)** Enterprise governance profile for `winvai-group/my-server` (personal `User` account on GitHub Free, public repository, solo maintainer with verified GPG commit/tag signing):

## Files
- `ruleset-tags.json` — immutable SemVer release tags (`refs/tags/v*`: blocks deletion, non-fast-forward, and updates).
- `ruleset-main.json` — Solo-Hardened branch ruleset for `main` (`bypass_actors: []`, `deletion`, `non_fast_forward`, `required_signatures`, PRs with `required_approving_review_count: 0`, `dismiss_stale_reviews_on_push: true`, `required_review_thread_resolution: true`, strict GitHub Actions status checks, **no** `required_linear_history` because `develop -> main` uses Merge Commit per [ADR-0001](../docs/adr/0001-dual-branch-and-os-matrix-gatekeeper.md)).
- `ruleset-develop.json` — Solo-Hardened branch ruleset for `develop` (same strict baseline without `Main Branch Gatekeeper`).
- `environment-release.json` — audit-only GitHub Environment `release` (`wait_timer: 0`, no manual reviewer gate, `custom_branch_policies: true`).
- `deployment-policy-release-tags.json` — restricts deployments targeting `release` strictly to tags matching `v*`.
- `apply-governance.sh` — idempotent helper (dry-run by default; pass `--apply` to mutate GitHub, `--remove-classic-protection` to retire duplicated classic branch protection after confirming rulesets are active).

## Deferred Follow-Up
- Add `{"context": "Dependency Review", "integration_id": 15368}` to `ruleset-main.json` and `ruleset-develop.json` **after** the updated `.github/workflows/ci.yml` executes at least once on a PR (so the check context exists in GitHub).
- When a second maintainer joins, raise `required_approving_review_count` to `>= 1` and enable `require_code_owner_review: true` and `require_last_push_approval: true`.
