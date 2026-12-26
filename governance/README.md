# Repository Governance Templates (GitHub Free / Public — Solo Maintainer)

These declarative payloads implement the **A(1) + B(1)** Enterprise governance profile for `winvai-group/my-server` (personal `User` account on GitHub Free, public repository, solo maintainer with verified GPG commit/tag signing):

## Files
- `ruleset-tags.json` — immutable SemVer release tags (`refs/tags/v*`: `bypass_actors: []`, blocks deletion, non-fast-forward, and updates).
- `ruleset-main.json` — Solo-Hardened branch ruleset for `main` (`bypass_actors: []`, `deletion`, `non_fast_forward`, `required_signatures`, `allowed_merge_methods: ["merge"]` per [ADR-0001](../docs/adr/0001-dual-branch-and-os-matrix-gatekeeper.md), PRs with `required_approving_review_count: 0`, `dismiss_stale_reviews_on_push: true`, `required_review_thread_resolution: true`, strict GitHub Actions status checks including `Main Branch Gatekeeper`, `Dependency Review`, and `CodeQL (actions)`).
- `ruleset-develop.json` — Solo-Hardened branch ruleset for `develop` (same strict baseline with `allowed_merge_methods: ["squash"]` and without `Main Branch Gatekeeper`).
- `environment-release.json` — audit-only GitHub Environment `release` (`wait_timer: 0`, no manual reviewer gate, `custom_branch_policies: true`).
- `deployment-policy-release-tags.json` — restricts deployments targeting `release` strictly to tags matching `v*`.
- `environment-staging.json` — GitHub Environment `staging` (required reviewer `winvai-group` user ID `358780764`, `prevent_self_review: false`, `custom_branch_policies: true` restricted to branches `develop` and `main`).
- `apply-governance.sh` — idempotent helper (dry-run by default; pass `--apply` to mutate GitHub, `--remove-classic-protection` to retire duplicated classic branch protection). Manages repository merge hygiene (`delete_branch_on_merge`, `allow_rebase_merge: false`, `allow_auto_merge: true`), security toggles (`vulnerability-alerts`, `automated-security-fixes`, `secret_scanning` + push protection with `403`/`422` fallback), `immutable-releases`, Actions permissions (`default_workflow_permissions: read`, `sha_pinning_required: true`, selected allowlist), rulesets, and `release` + `staging` Environments.

## Deferred Follow-Up
- When a second maintainer joins, raise `required_approving_review_count` to `>= 1` and enable `require_code_owner_review: true`, `require_last_push_approval: true`, and `prevent_self_review: true` on `staging`.
