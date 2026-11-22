#!/bin/bash
# ==============================================================================
# .agents/hooks/session-start.sh
# Purpose: Antigravity SessionStart lifecycle hook.
#          Outputs JSON payload to inject workspace orientation into context.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CURRENT_VER="1.0.0"
if [[ -f "${REPO_ROOT}/VERSION" ]]; then
    CURRENT_VER="$(cat "${REPO_ROOT}/VERSION" | tr -d '[:space:]')"
fi

MESSAGE="[linux-hardening-setup] Production workspace active (v${CURRENT_VER}). Invariants enforced: Zero Magic Numbers, Doc Sync before commit, 10-OS Matrix Gatekeeper for main branch."

python3 -c "
import json, sys
msg = sys.argv[1]
payload = {
    'injectSteps': [
        {
            'systemMessage': {
                'systemMessage': msg
            }
        }
    ]
}
print(json.dumps(payload))
" "${MESSAGE}"
