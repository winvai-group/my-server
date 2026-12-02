---
name: doc-sync
description: >-
  Use this skill to audit and ensure that English and Russian documentation (README.md,
  README_RU.md) are strictly synchronized with code flags and configuration parameters.
---

# Documentation Synchronization & Audit

This skill enforces zero-stale documentation across code updates.

## Procedure

1. **Synchronize Configuration Tables (if `config/server.conf.example` changed)**:
   Ensure `.agents/knowledge/server-conf-descriptions-ru.json` contains idiomatic Russian descriptions for every parameter in `config/server.conf.example`, then run:
   ```bash
   .agents/scripts/sync-docs.sh --sync
   ```

2. **Run Documentation Audit**:
   ```bash
   .agents/scripts/audit-doc-sync.sh
   ```

3. **Parity & Localization Check**:
   Ensure both `README.md` and `README_RU.md` contain:
   - All supported CLI flags for `deploy.sh` and `setup.sh` (`--config`, `--dry-run`, `--verify`, `--phase`, `--rollback`, `--reset-host-keys`, `--local`, `--help`).
   - The 2 canonical Ubuntu LTS targets (`Ubuntu 24.04 LTS`, `Ubuntu 26.04 LTS`).
   - All key configuration parameters from `config/server.conf.example` with localized descriptions: English (`*(empty)*`) in `README.md` and Russian (`*(пусто)*`, verified Cyrillic translations) in `README_RU.md`.
   - Clear language switcher at the top of both documents.

4. **Pre-Commit Enforcement**:
   Ensure documentation modifications are staged alongside code changes before executing `git commit`.
