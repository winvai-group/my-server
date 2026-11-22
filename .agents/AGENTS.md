# .agents Workspace Master Rules

This folder houses the automation, rules, skills, and knowledge base for the `linux-hardening-setup` production environment.

## Directory Structure
- `rules/`: Modular rules loaded hierarchically by Antigravity.
- `skills/`: On-demand procedural runbooks for agents (`os-matrix-test`, `doc-sync`, `release-version`, etc.).
- `scripts/`: Executable linters, test orchestrators, and generators.
- `knowledge/`: Persistent memory of distro quirks (`distro-quirks.md`) and matrix test state (`os-matrix-state.json`).
- `hooks/`: Antigravity lifecycle hooks and Git pre-commit/pre-push hooks.
- `hooks.json`: Lifecycle hook configurations.
