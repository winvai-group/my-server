# Rule: Test Configuration Generation Standard

## 1. Conformance to `server.conf.example`
When generating configuration files for automated testing, integration suites, or CI runs:
- Test configurations MUST be generated directly from `config/server.conf.example`.
- The generated `*.conf` file MUST preserve 100% identical comment lines, documentation blocks, section banners, formatting, and default values.
- Only the specific target machine variables (such as `SERVER_IP`, `SSH_PORT`, `INITIAL_USER`, `TARGET_SSH_PORT`) may be modified.

## 2. Automated Generation Engine
- Always use `.agents/scripts/generate-test-conf.sh` to produce test configs:
  ```bash
  .agents/scripts/generate-test-conf.sh --output tests/conf/target.conf --set SERVER_IP=192.168.1.10
  ```
- The generator automatically verifies comment fidelity against `config/server.conf.example` and halts if any comment line diverges.
