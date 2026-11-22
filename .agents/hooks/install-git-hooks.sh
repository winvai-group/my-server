#!/bin/bash
# ==============================================================================
# .agents/hooks/install-git-hooks.sh
# Purpose: Activate git hooks by configuring git core.hooksPath.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

chmod +x "${SCRIPT_DIR}/git-hooks/pre-commit"
chmod +x "${SCRIPT_DIR}/git-hooks/pre-push"
chmod +x "${SCRIPT_DIR}/pre-tool-check.sh"
chmod +x "${SCRIPT_DIR}/session-start.sh"

git -C "${REPO_ROOT}" config core.hooksPath .agents/hooks/git-hooks

echo "[SUCCESS] Git hooks installed. core.hooksPath set to .agents/hooks/git-hooks"
