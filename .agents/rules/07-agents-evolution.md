# Rule: Continuous Agent Self-Improvement & Evolution

## 1. Persistent Operational Learning
The `.agents` environment is designed to evolve continuously as agents and engineers work on the project.
Whenever an agent encounters and resolves a new OS behavioral quirk, package conflict, service nuance, or edge case:
1. The agent MUST NOT only fix the immediate code issue, but also record the finding into `.agents/knowledge/distro-quirks.md`.
2. The agent must update the relevant rules or skills if the procedural workflow changes.
3. Use `.agents/scripts/update-agent-memory.sh` to record entries consistently:
   ```bash
   .agents/scripts/update-agent-memory.sh --distro "target-os" --title "Quirk summary" --desc "Issue details" --fix "Remediation applied"
   ```

## 2. Agent Precision Mandate
- Before attempting Ubuntu LTS hardening modifications, agents must review `.agents/knowledge/distro-quirks.md` and `.agents/knowledge/prompt-spec-reference.md`.
- Agents must follow the structured runbooks defined in `.agents/skills/`.
