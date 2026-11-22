---
name: zero-magic-audit
description: >-
  Use this skill to scan codebase and documentation for raw magic numbers,
  hardcoded IP addresses, domains, and non-configured operational credentials.
---

# Zero Magic Numbers & Hardcoded Values Audit

This skill validates the strict configuration invariant: zero hardcoded environment data.

## Procedure

1. **Run Scanner**:
   ```bash
   .agents/scripts/audit-magic-numbers.sh
   ```

2. **Remediation Guide**:
   - If a raw networking port is detected: Replace with named constant from `lib/constants.sh` (e.g. `PORT_SSH_DEFAULT`, `PORT_HTTP`, `PORT_HTTPS`).
   - If a hardcoded IP address is detected: Extract into `config/server.conf` and reference via configuration variable.
   - If an administrative username is detected: Reference via `${TARGET_ADMIN_USER}`.
