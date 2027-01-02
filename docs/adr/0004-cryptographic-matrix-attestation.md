# 0004. Cryptographic Matrix State Attestation (`os-matrix-state.json.asc`)

- **Status**: Accepted (WP-10 key ceremony completed `2026-12-27`; fingerprints pinned in `release.yml` and `os_matrix_def.sh`)
- **Date**: 2026-12-27

## Context

Under the solo-maintainer GitHub Free (Public) model, self-hosted runners are prohibited due to fork-PR arbitrary code execution risks. Previously, `.agents/knowledge/os-matrix-state.json` was committed to Git without a cryptographic signature, allowing `verify_all_targets_passed` to trust `attested_by` strings without proving that the operator actually executed the `2 Ubuntu LTS × 4 profiles` VMware E2E matrix.

## Decision

1. **Separated Offline Root + Dual Signing Subkeys (WP-10):**
   - Primary offline Ed25519 `[C]` key (`5y` TTL), kept offline outside CI and developer hosts.
   - Dedicated `[S]` subkey #1 (`RELEASE_SUB_FPR`, `1y` TTL) strictly for signing annotated release tags (`v*`) and commits (`.github/release-gpg-pubkey.asc`).
   - Dedicated `[S]` subkey #2 (`MATRIX_SUB_FPR`, `1y` TTL) strictly for signing `.agents/knowledge/os-matrix-state.json.asc` (`.github/matrix-attestor-pubkey.asc`).
2. **Strict Domain Separation in Verifiers:** Both `release.yml` and `gatekeeper-main.sh` / `os_matrix_def.sh` verify **both** `VALIDSIG` fields (`$3 == SUBKEY_FPR` AND `$12 == PRIMARY_FPR`), reject `BADSIG`/`ERRSIG`/`EXPKEYSIG`/`REVKEYSIG`, and require **exactly one** `VALIDSIG` line and **exactly one** `pub` + **one** `sub` in each `.asc` keyring read strictly from `origin/main` (never from the untrusted PR HEAD).
3. **Operator-Only Signing Tool (`.agents/scripts/sign-matrix-state.sh`):** Fails closed if invoked with `CI=true` or `GITHUB_ACTIONS=true`, validates schema v2 + `8/8` Docker + `8/8` VMware (`verify_reboot=true`, `verify_live=true`) + matching `code_tree_hash`, and requires a 40-hex subkey fingerprint ending with `!`.
4. **Backwards Compatibility:** Historical tags `< v2.4.0` (including immutable `v2.3.0`) remain untouched. All promotions to `main` and releases `>= v2.4.0` require a valid detached signature.

## Consequences

- **Positive:** Eliminates unsigned self-attestation in `os-matrix-state.json`; guarantees strict cryptographic separation between release tag signing and matrix verification; keeps all private keys completely out of GitHub Secrets and AI agent context.
- **Trade-off:** Operator must run `.agents/scripts/sign-matrix-state.sh` after real VMware matrix runs and rotate `[S]` subkeys annually.
- **Future Evolution:** When migrating from a personal GitHub Free account to a GitHub Organization, replace or supplement detached GPG attestation with a dedicated GitHub App posting signed Check Runs bound to `code_tree_hash`.
