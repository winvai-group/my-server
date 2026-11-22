---
name: test-conf-generator
description: >-
  Use this skill to generate test configuration files (*.conf) from config/server.conf.example
  with 100% identical comments, formatting, and section headers.
---

# Test Configuration Generation Skill

This skill enforces strict comment and format preservation when generating `.conf` files.

## Procedure

1. **Generate Configuration**:
   Use `.agents/scripts/generate-test-conf.sh`:
   ```bash
   .agents/scripts/generate-test-conf.sh \
     --output config/test-env.conf \
     --set SERVER_IP="192.168.122.50" \
     --set INITIAL_USER="ubuntu" \
     --set INITIAL_AUTH_METHOD="password" \
     --set TARGET_SSH_PORT=2222
   ```

2. **Verify Comment Fidelity**:
   The generator automatically validates that all comments, empty lines, and documentation headers match `config/server.conf.example`.

3. **Verify Permissions**:
   The generated file is automatically protected with `chmod 600`.
