# Repository Governance Templates (GitHub Free / Public)

These declarative payloads implement the Enterprise governance profile for `winvai-group/my-server` (personal `User` account on GitHub Free, public repository, verified GPG commit/tag signing) with both **solo** (default) and ready-to-enable **team** profiles:

## Files
- `ruleset-tags.json` — immutable SemVer release tags (`refs/tags/v*`: `bypass_actors: []`, blocks deletion, non-fast-forward, updates, and unsigned tags via `required_signatures`).
- `ruleset-main.json` / `ruleset-main.team.json` — branch ruleset for `main` (`allowed_merge_methods: ["merge"]` per [ADR-0001](../docs/adr/0001-dual-branch-and-os-matrix-gatekeeper.md)).
- `ruleset-develop.json` / `ruleset-develop.team.json` — branch ruleset for `develop` (`allowed_merge_methods: ["squash"]`, without `Main Branch Gatekeeper`).
- `environment-release.json` — GitHub Environment `release` (`wait_timer: 15` minutes cancellation window before artifact publication, `custom_branch_policies: true`).
- `deployment-policy-release-tags.json` — restricts deployments targeting `release` strictly to tags matching `v*`.
- `environment-staging.json` / `environment-staging.team.json` — GitHub Environment `staging` restricted to branches `develop` and `main`.
- `apply-governance.sh` — idempotent helper (dry-run by default; pass `--apply` to mutate GitHub, `--mode solo|team`, `--reviewer-ids id1[,id2]`, `--prune-env-policies`, `--remove-classic-protection`). Performs read-back verification of `secret_scanning`, `secret_scanning_push_protection`, `private-vulnerability-reporting`, `immutable-releases`, `actions/permissions`, active rulesets, `environment: release` (`wait_timer == 15`), and `environment: staging` (`custom_branch_policies`, `prevent_self_review`, reviewers). Unexpected deployment branch/tag policies fail closed under `--apply` unless `--prune-env-policies` is explicitly passed. In `--mode solo` with a custom `--owner`, the reviewer User ID is resolved dynamically via `--reviewer-ids` or `GET /users/{owner}`.

## Solo vs Team Profile (`--mode solo|team`)

| Setting | `solo` (default) | `team` (`--reviewer-ids id1,id2`) |
| :--- | :--- | :--- |
| `required_approving_review_count` | `0` | `1` |
| `require_code_owner_review` | `false` | `true` |
| `require_last_push_approval` | `false` | `true` |
| `dismiss_stale_reviews_on_push` | `true` | `true` |
| `required_review_thread_resolution` | `true` | `true` |
| `staging` `prevent_self_review` | `false` | `true` |
| `staging` reviewers | `1` (`358780764`) | `>= 2` distinct numeric User IDs (fail-closed) |
| `release` `wait_timer` | `15` min | `15` min |

## GitHub Free (Public) Secret Scanning Limits (L-5)
- `secret_scanning` and `secret_scanning_push_protection` are **enabled and verified fail-closed**.
- `secret_scanning_non_provider_patterns` and `secret_scanning_validity_checks` require paid GitHub Secret Protection (Team/Enterprise orgs) and are **unavailable on personal GitHub Free**; `apply-governance.sh` reports their state as `[INFO]` without attempting unsupported API mutations.

## Solo Maintainer Governance Decision (GitHub Free / Public)
This repository intentionally operates in **`solo` mode** on a personal GitHub Free account (`winvai-group`); organization/team migration is out of scope. The `*.team.json` files are retained strictly as inactive reserves. Compensating controls enforced in production:
- Hardware-backed 2FA/passkeys on the personal GitHub account.
- Air-gapped offline Ed25519 `[C]` root GPG key with separate annual `[S]` subkeys (`RELEASE_SUB_FPR`, `MATRIX_SUB_FPR`); **zero** private keys stored in GitHub Secrets.
- Prohibition of `self-hosted` runners on public repositories; VMware E2E runs out-of-band with verified detached GPG attestation.
- Repository Rulesets (`bypass_actors: []`, `required_signatures`), `sha_pinning_required: true`, `allowed_actions: selected`, and `immutable-releases`.

## Release & Matrix Attestation GPG Key Rotation (WP-1 / WP-10)
- **Legacy key (retain for historical tags `<= v2.3.0`):** Ed25519 `[SC]` fingerprint `073BA262A7FF303753050B3CBEE4B93A8BCF8C57` (expires `2028-12-22`). Do **not** remove this key from GitHub account settings so `v2.3.0` remains `Verified`.
- **Active hierarchy (rotated `2026-12-27`, cutover tag `v2.4.0`):**
  - Offline primary Ed25519 `[C]` key (`5y` TTL): `E6C8B455577EF998BF014A224C4451BC505A4BF3` (never stored on the workstation or in CI; encrypted offline backup + revocation cert).
  - Dedicated `[S]` subkey #1 (`RELEASE_SUB_FPR`, `1y` TTL): `C3FF21576D42F6F946C49DF5211D1713DE8A6D02` — exported minimally into `.github/release-gpg-pubkey.asc` and pinned in `.github/workflows/release.yml` (`git config --local user.signingkey "C3FF21576D42F6F946C49DF5211D1713DE8A6D02!"`).
  - Dedicated `[S]` subkey #2 (`MATRIX_SUB_FPR`, `1y` TTL): `77FCFE3EA400D986FC185F0947565564760A4143` — exported minimally into `.github/matrix-attestor-pubkey.asc` and pinned in `.agents/scripts/lib/os_matrix_def.sh` (`MATRIX_SIGNING_KEY="77FCFE3EA400D986FC185F0947565564760A4143!" .agents/scripts/sign-matrix-state.sh`).
- **Annual rotation (30 days before expiry):** generate or extend `[S]` subkeys inside the offline `GNUPGHOME`, re-export both `.asc` files with `!`, and update the pinned `(PRIMARY_FPR, SUBKEY_FPR)` constants in `.github/workflows/release.yml` and `.agents/scripts/lib/os_matrix_def.sh` via a signed PR to `main`.
- **Compromise response:** revoke only the compromised `[S]` subkey (`revkey`) in the offline environment without rotating the primary `[C]` key or the unaffected `[S]` subkey.
