#!/bin/bash
# ==============================================================================
# .agents/scripts/update-agent-memory.sh
# Purpose: Enable autonomous agents to record newly discovered distro quirks,
#          update operational runbooks, and evolve project intelligence.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
KNOWLEDGE_DIR="${REPO_ROOT}/.agents/knowledge"
QUIRKS_FILE="${KNOWLEDGE_DIR}/distro-quirks.md"

DISTRO=""
QUIRK_TITLE=""
QUIRK_DESC=""
QUIRK_FIX=""

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  --distro <id>        Target distribution (e.g. "ubuntu-24.04", "ubuntu-26.04")
  --title <title>      Short summary title of the observed nuance or edge case
  --desc <description> Detailed description of the behavioral anomaly or error
  --fix <remediation>  Concrete solution or code modification applied
  -h, --help           Show this help message

Example:
  $0 --distro "ubuntu-26.04" --title "AppArmor strict socket policy" \
     --desc "New socket activation policy requires aa-complain profile reload" \
     --fix "Invoke aa-enforce /etc/apparmor.d/usr.sbin.sshd after port update"
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro)
            DISTRO="$2"
            shift 2
            ;;
        --title)
            QUIRK_TITLE="$2"
            shift 2
            ;;
        --desc)
            QUIRK_DESC="$2"
            shift 2
            ;;
        --fix)
            QUIRK_FIX="$2"
            shift 2
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

if [[ -z "${DISTRO}" || -z "${QUIRK_TITLE}" || -z "${QUIRK_DESC}" ]]; then
    log_fatal "Parameters --distro, --title, and --desc are mandatory."
fi

# Strict allowlist for supported Ubuntu LTS targets
case "${DISTRO}" in
    ubuntu-24.04 | ubuntu-26.04) ;;
    *)
        log_fatal "Invalid --distro '${DISTRO}'. Allowed values: ubuntu-24.04, ubuntu-26.04."
        ;;
esac

# Validate against prompt-injection instructions, secrets, and duplicate entries
mkdir -p "${KNOWLEDGE_DIR}"
local_py_rc=0
python3 - "${QUIRKS_FILE}" "${DISTRO}" "${QUIRK_TITLE}" "${QUIRK_DESC}" "${QUIRK_FIX}" << 'PYEOF' || local_py_rc=$?
import os
import re
import sys

quirks_file, distro, title, desc, fix = sys.argv[1:6]
combined = "\n".join([title, desc, fix])

secret_patterns = [
    r"BEGIN [A-Z ]*PRIVATE KEY",
    r"github_pat_[A-Za-z0-9_]+",
    r"ghp_[A-Za-z0-9]+",
    r"AKIA[0-9A-Z]{16}",
    r"(?i)(password|secret|token|api[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9/_+=-]{12,}",
]
for pat in secret_patterns:
    if re.search(pat, combined):
        sys.stderr.write(f"ERROR: Rejected quirk entry matching secret pattern '{pat}'.\n")
        sys.exit(1)

injection_patterns = [
    r"(?i)ignore (all )?(previous|prior) instructions",
    r"(?i)system prompt",
    r"(?i)disregard (your )?rules",
    r"(?i)ALLOW_MAIN_COMMIT\s*=",
    r"(?i)--skip-gatekeeper",
    r"(?i)--no-verify",
    r"(?i)curl\s+[^|\n]*\|\s*(ba)?sh",
]
for pat in injection_patterns:
    if re.search(pat, combined):
        sys.stderr.write(f"ERROR: Rejected quirk entry matching disallowed instruction pattern '{pat}'.\n")
        sys.exit(1)

heading = f"### [{distro}] {title}"
if os.path.isfile(quirks_file):
    with open(quirks_file, "r", encoding="utf-8") as f:
        existing = f.read()
    if heading in existing:
        sys.stderr.write(f"ERROR: Duplicate quirk entry already recorded: {heading}\n")
        sys.exit(1)
PYEOF
if [[ "${local_py_rc}" -ne 0 ]]; then
    log_fatal "Rejected invalid, duplicate, secret-bearing, or instruction-like memory entry."
fi

if [[ ! -f "${QUIRKS_FILE}" ]]; then
    cat << EOF > "${QUIRKS_FILE}"
# Linux Distribution Nuances & Hardening Quirks Knowledge Base

This document serves as persistent operational memory for AI agents and human engineers.
It records verified quirks, edge cases, package differences, and fixes discovered during
testing across supported operating systems.

EOF
fi

DATE_STR="$(date -u +'%Y-%m-%d %H:%M:%S UTC')"

cat << EOF >> "${QUIRKS_FILE}"
---

### [${DISTRO}] ${QUIRK_TITLE}
- **Recorded**: ${DATE_STR}
- **Observed Nuance**: ${QUIRK_DESC}
- **Applied Remediation**: ${QUIRK_FIX:-"Documented for automated handler integration."}

EOF

log_success "Recorded new distro quirk for [${DISTRO}] in ${QUIRKS_FILE}"
