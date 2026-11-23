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

    # Determine Family
    if [[ "${OS_ID}" =~ ^(ubuntu|debian)$ || "${OS_ID_LIKE}" =~ (ubuntu|debian) ]]; then
        OS_FAMILY="debian"
        ADMIN_GROUP="sudo"
        FIREWALL_TOOL="ufw"
        MAC_TOOL="apparmor"
        SSH_SERVICE_NAME="ssh"
        PACKAGE_MANAGER="apt"
        AUTO_UPDATE_PKG="unattended-upgrades"
        AUTO_UPDATE_SERVICE="unattended-upgrades.service"
    elif [[ "${OS_ID}" =~ ^(rhel|centos|rocky|almalinux|fedora)$ || "${OS_ID_LIKE}" =~ (rhel|fedora|centos) ]]; then
        OS_FAMILY="rhel"
        ADMIN_GROUP="wheel"
        FIREWALL_TOOL="firewalld"
        MAC_TOOL="selinux"
        SSH_SERVICE_NAME="sshd"

        # Check for dnf5 vs dnf vs yum
        if command -v dnf5 &> /dev/null || (command -v dnf &> /dev/null && dnf --version 2>&1 | grep -qi "dnf5"); then
            PACKAGE_MANAGER="dnf5"
            AUTO_UPDATE_PKG="dnf5-plugin-automatic"
            AUTO_UPDATE_SERVICE="dnf5-automatic.timer"
        elif command -v dnf &> /dev/null; then
            PACKAGE_MANAGER="dnf"
            AUTO_UPDATE_PKG="dnf-automatic"
            AUTO_UPDATE_SERVICE="dnf-automatic-install.timer"
        elif command -v yum &> /dev/null; then
            PACKAGE_MANAGER="yum"
            AUTO_UPDATE_PKG="yum-cron"
            AUTO_UPDATE_SERVICE="yum-cron.service"
        else
            PACKAGE_MANAGER="dnf"
            AUTO_UPDATE_PKG="dnf-automatic"
            AUTO_UPDATE_SERVICE="dnf-automatic-install.timer"
        fi
    else
        log_fatal "Unsupported operating system distribution: ${OS_ID} (${OS_ID_LIKE})"
    fi

    # Check for Systemd SSH Socket Activation (Ubuntu 22.10+, 24.04+, 26.04+)
    SSH_SOCKET_ACTIVATION=false
    if systemctl is-active --quiet ssh.socket 2> /dev/null; then
        SSH_SOCKET_ACTIVATION=true
        log_info "Detected active OpenSSH systemd socket activation (ssh.socket)."
    fi

    # Check for Journald requirement for Fail2ban (missing rsyslog on modern Debian/Ubuntu)
    FAIL2BAN_REQUIRES_SYSTEMD_BACKEND=false
    if [[ "${OS_FAMILY}" == "debian" ]]; then
        local major_ver="${OS_VERSION_ID%%.*}"
        if [[ "${OS_ID}" == "ubuntu" && "${major_ver}" -ge 24 ]]; then
            FAIL2BAN_REQUIRES_SYSTEMD_BACKEND=true
        elif [[ "${OS_ID}" == "debian" && "${major_ver}" -ge 12 ]]; then
            FAIL2BAN_REQUIRES_SYSTEMD_BACKEND=true
        fi
    fi

    log_success "OS Profile: Family=${OS_FAMILY}, PkgMgr=${PACKAGE_MANAGER}, FW=${FIREWALL_TOOL}, MAC=${MAC_TOOL}"
}
