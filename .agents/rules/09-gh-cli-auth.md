# Rule: Isolated GitHub CLI (`gh`) Authentication Profiles

## 1. Non-Interactive Shell Requirement (`GH_CONFIG_DIR`)
Operators may optionally isolate GitHub CLI authentication using **per-repository `GH_CONFIG_DIR` profiles** with dedicated fine-grained PATs instead of relying on the global `~/.config/gh/hosts.yml`.

Because non-interactive shells (`run_command`, `make`, CI/agent subshells) do not evaluate interactive shell profile hooks, set `GH_CONFIG_DIR` explicitly when using isolated profiles:

- When executing `gh` directly from a non-interactive shell with an isolated profile, export or prefix `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"` (unless `GH_CONFIG_DIR` or `GH_TOKEN` is already set).
- Scripts that invoke `gh` (`dev-workflow.sh`, `lib/workflow_pr.sh`, `worktree-cleanup.sh`, `release-version.sh`, `check-dnscrypt-advisories.sh`, `check-upstream-pins.sh`, `governance/apply-governance.sh`) automatically resolve `GH_CONFIG_DIR` via `resolve_gh_config_dir` in `.agents/scripts/lib/common.sh` using `git rev-parse --git-common-dir` (supporting both main checkouts and worktrees) when neither `GH_CONFIG_DIR` nor `GH_TOKEN` is set.

## 2. Strict Security Invariants
- **No Global `gh auth login` Override**: Do not overwrite global `~/.config/gh` credentials when operating with isolated profiles. Target a dedicated profile via `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"`.
- **Zero Token / Credential Exposure**: NEVER read, `cat`, `grep`, or print any `hosts.yml` file, `gh auth token`, or raw PAT in stdout/stderr, logs, artifacts, or commits.
- **No Hardcoded User Paths**: NEVER hardcode `/home/<user>` paths in tracked files; always use `$HOME` / `${HOME}` or resolve paths dynamically.
- **Approved Auth Verification**: Only verify authentication using:
  ```bash
  GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>" gh auth status
  ```
  (`gh auth status` masks the token while confirming active account, protocol, and profile path.)
