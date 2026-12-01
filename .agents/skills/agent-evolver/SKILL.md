---
name: agent-evolver
description: >-
  Use this skill to record new Linux distribution quirks, update agent knowledge,
  and continuously improve agent execution accuracy across tasks.
---

# Agent Self-Improvement & Evolution Skill

This skill allows agents to update project memory and adapt to new operating system behaviors.

## Procedure

1. **Review Existing Knowledge Base**:
   Inspect `.agents/knowledge/distro-quirks.md` and `.agents/knowledge/prompt-spec-reference.md`.

2. **Log New Quirks**:
   Whenever a new package change, daemon behavior, or distro bug is resolved:
   ```bash
   .agents/scripts/update-agent-memory.sh \
     --distro "ubuntu-26.04" \
     --title "systemd-resolved stub conflict" \
     --desc "DNSStubListener requires explicit reload after modification" \
     --fix "Invoke systemctl restart systemd-resolved in Phase 5"
   ```

3. **Refine Skills and Rules**:
   If an operational requirement or best practice changes, update the relevant rule in `.agents/rules/` or skill in `.agents/skills/`.
