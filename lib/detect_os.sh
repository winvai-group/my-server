#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/detect_os.sh
# Purpose: Auto-detect operating system, release family, package and service managers.
# ==============================================================================
# shellcheck disable=SC2034,SC2317

# Include guard
if [[ -n "${_LINUX_HARDENING_DETECT_OS_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_DETECT_OS_LOADED=1

# Ensure common helpers and constants are loaded
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${SCRIPT_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/common.sh"

detect_operating_system() {
    log_info "Detecting target operating system and distro nuances..."

    if [[ ! -f /etc/os-release ]]; then
        log_fatal "Unsupported environment: /etc/os-release file not found."
    fi

    # Source os-release
    # shellcheck source=/dev/null
    source /etc/os-release

    OS_ID="$(echo "${ID:-}" | tr '[:upper:]' '[:lower:]')"
    OS_ID_LIKE="$(echo "${ID_LIKE:-}" | tr '[:upper:]' '[:lower:]')"
    OS_VERSION_ID="${VERSION_ID:-}"
    OS_CODENAME="${VERSION_CODENAME:-}"

    log_info "Raw OS info: ID=${OS_ID}, VERSION_ID=${OS_VERSION_ID}, CODENAME=${OS_CODENAME}"

    # Enforce Ubuntu-only target policy (validated exclusively on Ubuntu 24.04 LTS and 26.04 LTS)
    if [[ "${OS_ID}" != "ubuntu" || ("${OS_VERSION_ID}" != "24.04" && "${OS_VERSION_ID}" != "26.04") ]]; then
        log_fatal "Unsupported operating system '${OS_ID} ${OS_VERSION_ID}'. This suite supports exclusively Ubuntu 24.04 LTS and Ubuntu 26.04 LTS."
    fi

    OS_FAMILY="debian"
    ADMIN_GROUP="sudo"
    FIREWALL_TOOL="ufw"
    MAC_TOOL="apparmor"
    SSH_SERVICE_NAME="ssh"
    PACKAGE_MANAGER="apt"
    AUTO_UPDATE_PKG="unattended-upgrades"
    AUTO_UPDATE_SERVICE="unattended-upgrades.service"

    # Check for Systemd SSH Socket Activation (Ubuntu 24.04 LTS, 26.04 LTS)
    SSH_SOCKET_ACTIVATION=false
    if systemctl is-active --quiet ssh.socket 2> /dev/null; then
        SSH_SOCKET_ACTIVATION=true
        log_info "Detected active OpenSSH systemd socket activation (ssh.socket)."
    fi

    # Check for Journald requirement for Fail2ban (missing rsyslog on Ubuntu 24.04+ minimal images)
    FAIL2BAN_REQUIRES_SYSTEMD_BACKEND=false
    local major_ver="${OS_VERSION_ID%%.*}"
    if [[ "${major_ver}" =~ ^[0-9]+$ ]] && [[ "${major_ver}" -ge 24 ]]; then
        FAIL2BAN_REQUIRES_SYSTEMD_BACKEND=true
    fi

    log_success "OS Profile: Family=${OS_FAMILY}, PkgMgr=${PACKAGE_MANAGER}, FW=${FIREWALL_TOOL}, MAC=${MAC_TOOL}"
}
