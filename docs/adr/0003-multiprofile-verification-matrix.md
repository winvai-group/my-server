# 0003. Multi-Profile Verification Matrix (`2 Ubuntu LTS × 4 Profiles`)

- **Status**: Accepted (historical baseline `8/8 docker_smoke` + `8/8 real_host_e2e` originally recorded on commit `830815f`; active state tracked in `.agents/knowledge/os-matrix-state.json`)
- **Date**: 2026-12-27

## Context

Previously, `run-docker-matrix.sh` and `run-vmware-matrix.sh` verified only a single default configuration per Ubuntu LTS target (plus an opt-in `--colocated` flag on VMware only), leaving four canonical production profiles (`standalone-web`, `colocated-containers`, `vpn-gateway`, `vpn-nftables`) without uniform automated CI and `main` branch gatekeeper coverage.

## Decision

1. **Canonical Secret-Free Manifest (`.agents/knowledge/matrix-profiles.json`):** Track non-secret behavioral overrides for all 4 required profiles in a single JSON manifest validated fail-closed against `config/server.conf.example`, forbidden secret/environment keys, and `lib/common.sh` enum constraints. Include the manifest in `CODE_TREE_PATHS`.
2. **All 4 Profiles Mandatory (`2 × 4 = 8`):** Both `ubuntu-24.04` and `ubuntu-26.04` must pass all 4 profiles across `docker_smoke` and `real_host_e2e` before `main` promotion.
3. **Mandatory Persistence & Live Probes:** Every VMware profile run executes `--verify-reboot` and `--verify-live` by default; diagnostic omissions record `false` flags and fail the gatekeeper.
4. **Dual-Mode `.conf` Support:**
   - **Mode A (Automated):** Ephemeral `config/vmware-active-${os_id}-${profile_id}.conf` (`0600`) generated via `generate-test-conf.sh --json-stdin` and deleted immediately after each profile and in the `EXIT` trap.
   - **Mode B (Manual):** `.agents/scripts/generate-profile-confs.sh` (`make export-profiles`) exports git-ignored `config/profiles/u2404-*.conf` and `u2604-*.conf` (`0600`, 100% comment fidelity) without overwriting existing files unless `--force` is passed.
5. **State Schema v2:** `.agents/knowledge/os-matrix-state.json` stores per-profile records under `targets.<os>.<tier>.profiles.<profile_id>` and recomputes aggregate tier status fail-closed. Legacy schema v1 entries lacking `profiles` are rejected as `MISSING_PROFILES`.
6. **Strict VMware Isolation:** Full-Clone once per OS under `--reclone`, and mandatory `revertToSnapshot clean-baseline` before every profile. `--no-reset` is rejected when more than one profile is selected.

## Consequences

- **Positive:** Prevents silent regressions across standalone web, co-located container stacks, and protected network gateway/nftables topologies; eliminates hidden local-only test drift; protects secrets strictly via manifest allowlisting and `pre-tool-check.sh`.
- **Trade-off:** Full release verification increases sequential VMware wall-clock time to 8 clean-baseline cycles (end-to-end `2 × 4` runs complete reliably across both Ubuntu LTS targets; see `.agents/knowledge/os-matrix-state.json` timestamps).
- **Governance:** `.agents/hooks/pre-tool-check.sh` enforces write protection on `.agents/knowledge/matrix-profiles.json` via `is_protected_write_path()` and read protection on nested `config/profiles/*.conf` via `is_sensitive_read_path()`.
