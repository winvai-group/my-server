# Rule: Strict Zero Magic Numbers & Configuration Invariant

## 1. Absolute Prohibition of Operational Literals
Scripts, templates, and documentation must NEVER contain hardcoded environment-specific literals or raw magic numbers:
- **No Hardcoded IPs**: Never hardcode public or private IP addresses.
- **No Hardcoded Domains**: Never hardcode domain names or FQDNs.
- **No Hardcoded Usernames & Secrets**: Never hardcode admin account names, passwords, or tokens.
- **No Hardcoded Configurable Ports**: Never hardcode custom SSH ports, backend proxy ports, or dynamic ports in code logic.

## 2. Configuration-Driven Architecture
- **Immutable Protocol Constants**: Baseline networking ports (80, 443, 22, 53), timeouts, and permission modes must be declared as `readonly` constants in `lib/constants.sh` (e.g. `PORT_HTTP=80`, `PORT_SSH_DEFAULT=22`).
- **Dynamic Operational Parameters**: All variable machine parameters must be loaded and validated strictly from `config/server.conf`.
- **Pre-Commit Linter**: Run `.agents/scripts/audit-magic-numbers.sh` to enforce this rule before any commit.
