---
name: doc-sync
description: >-
  Use this skill to audit and ensure that English and Russian documentation (README.md,
  README_RU.md) are strictly synchronized with code flags and configuration parameters.
---

# Documentation Synchronization & Audit

This skill enforces zero-stale documentation across code updates.

## Procedure

1. **Run Documentation Audit**:
   ```bash
   .agents/scripts/audit-doc-sync.sh
   ```

2. **Parity Check**:
   Ensure both `README.md` and `README_RU.md` contain:
   - All supported CLI flags for `deploy.sh` and `setup.sh` (`--config`, `--dry-run`, `--rollback`, `--local`, `--help`).
   - All 10 supported OS targets.
   - All key configuration parameters from `config/server.conf.example`.
   - Clear language switcher at top of both documents.

3. **Pre-Commit Enforcement**:
   Ensure documentation modifications are staged alongside code changes before executing `git commit`.
