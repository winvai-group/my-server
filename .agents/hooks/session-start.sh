#!/bin/bash
# ==============================================================================
# .agents/hooks/session-start.sh
# Purpose: Antigravity SessionStart lifecycle hook.
#          Outputs JSON payload to inject workspace orientation and base-sync
#          warnings into context.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CURRENT_VER="0.0.0-unknown"
if [[ -f "${REPO_ROOT}/VERSION" ]]; then
    CURRENT_VER="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
fi

BASE_WARNING=""
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    CURRENT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
    if [[ "${CURRENT_BRANCH}" == "main" ]]; then
        BASE_WARNING=" WARNING: Active branch is 'main' (direct commits forbidden; work in a worktree from origin/develop)."
    elif git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/develop > /dev/null 2>&1; then
        BEHIND_COUNT="$(git -C "${REPO_ROOT}" rev-list --count HEAD..refs/remotes/origin/develop 2> /dev/null || echo "0")"
        if [[ "${BEHIND_COUNT}" =~ ^[0-9]+$ ]] && [[ "${BEHIND_COUNT}" -gt 0 ]]; then
            BASE_WARNING=" WARNING: Current branch '${CURRENT_BRANCH}' is ${BEHIND_COUNT} commit(s) behind origin/develop — run 'git fetch origin && git merge origin/develop' before editing."
        fi
    fi
fi

MESSAGE="[linux-hardening-setup] Production workspace active (v${CURRENT_VER}). Invariants enforced: Zero Magic Numbers, Doc Sync before commit, Ubuntu 24.04 & 26.04 Matrix Gatekeeper (Docker + VMware) for main branch.${BASE_WARNING}"

python3 -c "
import json
import sys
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
