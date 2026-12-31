# Rule: Isolated GitHub CLI (`gh`) Authentication Profiles

## 1. Non-Interactive Shell Requirement (`GH_CONFIG_DIR`)
On this workstation, GitHub CLI authentication uses **isolated per-repository `GH_CONFIG_DIR` profiles** with separate fine-grained PATs rather than the global `~/.config/gh/hosts.yml` (which is intentionally cleared).

Interactive shells set `GH_CONFIG_DIR` via `~/.bashrc`, **but non-interactive shells (`run_command`, `make`, `bash -c`, CI/agent subshells) do not trigger `PROMPT_COMMAND`**.

- Whenever executing `gh` directly from a non-interactive shell, ALWAYS export or prefix `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server"` (unless `GH_CONFIG_DIR` or `GH_TOKEN` is already set).
- Scripts that invoke `gh` (`dev-workflow.sh`, `lib/workflow_pr.sh`, `worktree-cleanup.sh`, `release-version.sh`, `check-dnscrypt-advisories.sh`, `check-upstream-pins.sh`, `governance/apply-governance.sh`) automatically resolve `GH_CONFIG_DIR` via `resolve_gh_config_dir` in `.agents/scripts/lib/common.sh` using `git rev-parse --git-common-dir` (supporting both main checkouts and worktrees) when neither `GH_CONFIG_DIR` nor `GH_TOKEN` is set.

## 2. Strict Security Invariants
- **No Global `gh auth login`**: NEVER run `gh auth login` into the global `~/.config/gh` directory or overwrite its cleared global state. Always target a dedicated profile via `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"`.
- **Zero Token / Credential Exposure**: NEVER read, `cat`, `grep`, or print any `hosts.yml` file, `gh auth token`, or raw PAT in stdout/stderr, logs, artifacts, or commits.
- **No Hardcoded User Paths**: NEVER hardcode `/home/<user>` paths in tracked files; always use `$HOME` / `${HOME}` or resolve paths dynamically.
- **Approved Auth Verification**: Only verify authentication using:
  ```bash
  GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server" gh auth status
  ```
  (`gh auth status` masks the token while confirming active account, protocol, and profile path.)
