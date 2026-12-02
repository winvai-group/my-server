# Rule: Mandatory Documentation Synchronization Invariant

## 1. Zero Stale Documentation Mandate
All documentation must reflect the exact current state of the codebase at all times.
- If any script (`deploy.sh`, `setup.sh`, `lib/*.sh`), template, or configuration key is modified, both `README.md` (English) and `README_RU.md` (Russian) MUST be updated to reflect the change **before creating a git commit**.
- Documentation must always provide complete parity between the English and Russian editions.

## 2. Documented Coverage Requirements
Both `README.md` and `README_RU.md` must accurately document:
- All CLI flags and options (`--config`, `--dry-run`, `--verify`, `--phase`, `--rollback`, `--reset-host-keys`, `--local`, `--help`).
- The 2 canonical Ubuntu LTS targets (`Ubuntu 24.04 LTS`, `Ubuntu 26.04 LTS`).
- All key parameters exposed in `config/server.conf.example`.
- Operational security rules and zero magic numbers requirements.

## 3. Pre-Commit Verification
Execute `.agents/scripts/audit-doc-sync.sh` before staging or committing changes. A commit will be rejected if code changes are present without matching documentation updates.
