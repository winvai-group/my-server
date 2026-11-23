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
  --distro <id>        Target distribution (e.g. "ubuntu-24.04", "debian-13", "almalinux-10")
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

mkdir -p "${KNOWLEDGE_DIR}"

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
