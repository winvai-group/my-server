#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase6_audit.sh
# Purpose: Phase 6 - Auditd Rules, Journald Limits, Lynis, and Restic Backup Readiness.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

run_phase6_audit() {
    log_info "================================================================="
    log_info "PHASE 6: Auditing, Logging Caps & Encrypted Backup Readiness"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 1. Auditd Installation and CIS Rules Deployment
    # --------------------------------------------------------------------------
    log_info "Configuring auditd kernel auditing subsystem..."

    if [[ "${OS_FAMILY}" == "debian" ]]; then
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
        DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
            -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" auditd audispd-plugins
    else
        timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y audit
    fi

    local audit_rules_dir="/etc/audit/rules.d"
    local audit_dropin="${audit_rules_dir}/99-hardening.rules"
    mkdir -p "${audit_rules_dir}"
    backup_config_file "${audit_dropin}"

    local audit_template="${LIB_DIR}/../templates/audit/99-hardening.rules.template"
    if [[ ! -f "${audit_template}" ]]; then
        log_fatal "Audit rules template not found at ${audit_template}"
    fi

    cp -f "${audit_template}" "${audit_dropin}"
    chmod "${PERM_SECURE_CONFIG}" "${audit_dropin}"
    chown root:root "${audit_dropin}" 2> /dev/null || true
    if command -v restorecon &> /dev/null; then
        restorecon "${audit_dropin}" 2> /dev/null || true
    fi

    systemctl enable auditd 2> /dev/null || true
    if command -v augenrules &> /dev/null; then
        augenrules --load > /dev/null 2>&1 || true
    fi
    systemctl restart auditd 2> /dev/null || service auditd restart 2> /dev/null || true
    log_success "Auditd rules deployed and loaded."

    # --------------------------------------------------------------------------
    # 2. Systemd-Journald Disk Space Caps
    # --------------------------------------------------------------------------
    log_info "Enforcing disk space limit (${JOURNALD_MAX_USE}) on systemd-journald..."

    local journald_dropin_dir="/etc/systemd/journald.conf.d"
    local journald_dropin="${journald_dropin_dir}/99-limits.conf"
    mkdir -p "${journald_dropin_dir}"
    backup_config_file "${journald_dropin}"

    local journald_template="${LIB_DIR}/../templates/journald/99-limits.conf.template"
    sed -e "s|{{JOURNALD_MAX_USE}}|${JOURNALD_MAX_USE}|g" \
        "${journald_template}" > "${journald_dropin}"
    chmod "${PERM_PUBLIC_CONFIG}" "${journald_dropin}"

    systemctl restart systemd-journald
    log_success "systemd-journald restarted with ${JOURNALD_MAX_USE} cap."

    # --------------------------------------------------------------------------
    # 3. Lynis Security Auditing Tool Installation
    # --------------------------------------------------------------------------
    log_info "Ensuring Lynis compliance audit scanner is available..."
    if ! command -v lynis &> /dev/null; then
        if [[ "${OS_FAMILY}" == "debian" ]]; then
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" lynis 2> /dev/null || true
        else
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y lynis 2> /dev/null || true
        fi
    fi

    if command -v lynis &> /dev/null; then
        log_success "Lynis installed: $(lynis show version 2> /dev/null || echo 'active')"
    else
        log_warn "Lynis package was not available in standard repository; continuing."
    fi

    # --------------------------------------------------------------------------
    # 4. Restic Encrypted Backup Setup & Systemd Timers
    # --------------------------------------------------------------------------
    log_info "Deploying Restic encrypted backup infrastructure..."

    if ! command -v restic &> /dev/null; then
        if [[ "${OS_FAMILY}" == "debian" ]]; then
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" restic
        else
            if ! rpm -q epel-release &> /dev/null; then
                timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" -y install epel-release 2> /dev/null || true
            fi
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y restic
        fi
    fi

    mkdir -p /etc/restic
    chmod "${PERM_SSH_DIR}" /etc/restic

    local restic_script="/usr/local/bin/restic-backup.sh"
    backup_config_file "${restic_script}"

    local restic_template="${LIB_DIR}/../templates/restic/restic-backup.sh.template"
    sed -e "s|{{RESTIC_REPOSITORY}}|${RESTIC_REPOSITORY}|g" \
        -e "s|{{BACKUP_RETENTION_DAYS}}|${BACKUP_RETENTION_DAYS}|g" \
        "${restic_template}" > "${restic_script}"
    chmod "${PERM_EXEC_SCRIPT}" "${restic_script}"

    # Deploy systemd service and timer
    local service_file="/etc/systemd/system/restic-backup.service"
    local timer_file="/etc/systemd/system/restic-backup.timer"
    backup_config_file "${service_file}"
    backup_config_file "${timer_file}"

    cp -f "${LIB_DIR}/../templates/restic/restic-backup.service.template" "${service_file}"
    cp -f "${LIB_DIR}/../templates/restic/restic-backup.timer.template" "${timer_file}"
    chmod "${PERM_PUBLIC_CONFIG}" "${service_file}" "${timer_file}"
    chown root:root "${service_file}" "${timer_file}" 2> /dev/null || true
    if command -v restorecon &> /dev/null; then
        restorecon "${service_file}" "${timer_file}" 2> /dev/null || true
    fi

    systemctl daemon-reload
    systemctl enable restic-backup.timer
    systemctl start restic-backup.timer
    log_success "Restic backup script and daily systemd timer configured."

    # Re-enable and start unattended-upgrades and background update timers after package operations complete
    if [[ "${OS_FAMILY}" == "debian" ]]; then
        systemctl enable --now unattended-upgrades.service 2> /dev/null || true
        systemctl start apt-daily.timer apt-daily-upgrade.timer 2> /dev/null || true
    fi

    log_success "Phase 6 Auditing, Logging, and Backup setup complete."
}
