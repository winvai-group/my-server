#!/bin/bash
# ==============================================================================
# .agents/hooks/pre-tool-check.sh
# Purpose: Antigravity PreToolUse hook for run_command.
#          Blocks prohibited operations (e.g. unverified push to main).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Read JSON payload from stdin
PAYLOAD="$(cat)"

python3 -c "
import sys, json, re, subprocess

payload_raw = sys.argv[1]
repo_root = sys.argv[2]
gatekeeper_script = f'{repo_root}/.agents/scripts/gatekeeper-main.sh'

try:
    payload = json.loads(payload_raw)
except Exception:
    print(json.dumps({'decision': 'allow'}))
    sys.exit(0)

tool_call = payload.get('toolCall', {})
args = tool_call.get('args', {})
cmd = args.get('CommandLine', '')

# Check if command is pushing to main or updating main branch
if re.search(r'\bgit\s+push\b.*\bmain\b', cmd):
    # Run gatekeeper
    res = subprocess.run([gatekeeper_script, '--branch', 'main'], cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        decision = {
            'decision': 'deny',
            'reason': 'BLOCKED BY GATEKEEPER: Both Ubuntu LTS targets (24.04 & 26.04 Docker + VMware E2E) must pass before pushing to branch main.\n' + res.stdout
        }
        print(json.dumps(decision))
        sys.exit(0)

print(json.dumps({'decision': 'allow'}))
" "${PAYLOAD}" "${REPO_ROOT}"
