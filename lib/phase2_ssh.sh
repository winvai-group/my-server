#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase2_ssh.sh
# Purpose: Phase 2 - OpenSSH Hardening and systemd socket activation migration.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

#######################################
# Neutralizes conflicting Port, PasswordAuthentication, and PermitRootLogin
# directives in an OpenSSH configuration file.
# Arguments:
#   Path to sshd configuration file
#######################################
sanitize_sshd_directives() {
    local target_file="$1"

    sed -i -E 's/^[[:space:]]*Port[[:space:]]+[0-9]+/#Port overridden by 00-hardening.conf/' "${target_file}" 2> /dev/null || true
    sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+yes([[:space:]]|$).*/PasswordAuthentication no/' "${target_file}" 2> /dev/null || true
    sed -i -E 's/^[[:space:]]*PermitRootLogin[[:space:]]+(yes|prohibit-password|without-password|forced-commands-only)([[:space:]]|$).*/PermitRootLogin no/' "${target_file}" 2> /dev/null || true
}

#######################################
# Renders the hardened OpenSSH drop-in configuration to the specified path.
# Globals:
#   TARGET_SSH_PORT, TARGET_ADMIN_USER, SSH_MAX_AUTH_TRIES, SSH_MAX_SESSIONS,
#   SSH_LOGIN_GRACE_TIME, SSH_CLIENT_ALIVE_INTERVAL, SSH_CLIENT_ALIVE_COUNT_MAX
# Arguments:
#   Destination file path (e.g. /etc/ssh/sshd_config.d/00-hardening.conf)
#######################################
render_ssh_hardening_dropin() {
    local output_path="$1"
    local allow_tcp_fwd="${SSH_ALLOW_TCP_FORWARDING:-${DEFAULT_SSH_ALLOW_TCP_FORWARDING}}"
    local effective_allowed_users="${TARGET_ADMIN_USER}"
    if [[ -n "${SSH_ALLOWED_USERS:-}" ]]; then
        effective_allowed_users="${SSH_ALLOWED_USERS}"
        if [[ " ${effective_allowed_users} " != *" ${TARGET_ADMIN_USER} "* ]]; then
            effective_allowed_users="${TARGET_ADMIN_USER} ${effective_allowed_users}"
        fi
    fi

    cat << EOF > "${output_path}"
# linux-hardening-setup: OpenSSH Server Hardening
# Generated $(date '+%Y-%m-%d %H:%M:%S')

# Dedicated Hardened Port
Port ${TARGET_SSH_PORT}

# Authentication & Access Control
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
AllowUsers ${effective_allowed_users}
LogLevel ${SSH_LOG_LEVEL}

# Security Limits & Session Parameters
MaxAuthTries ${SSH_MAX_AUTH_TRIES}
MaxSessions ${SSH_MAX_SESSIONS}
LoginGraceTime ${SSH_LOGIN_GRACE_TIME}
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT_MAX}

# Modern Cryptographic Algorithms
KexAlgorithms ${SSH_KEX_ALGORITHMS}
Ciphers ${SSH_CIPHERS}
MACs ${SSH_MACS}

# Forwarding Restrictions
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding ${allow_tcp_fwd}
GatewayPorts no
PermitTunnel no

# HostKey / Protocol Integrity
StrictModes yes
UsePAM yes
EOF
}

run_phase2_ssh() {
    log_info "================================================================="
    log_info "PHASE 2: OpenSSH Hardening & Socket Activation Migration"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 1. Anti-Lockout Pre-Flight Checks
    # --------------------------------------------------------------------------
    local user_home
    user_home="$(get_user_home "${TARGET_ADMIN_USER}")"
    if [[ -z "${user_home}" ]]; then
        log_fatal "Anti-Lockout: Unable to determine home directory for ${TARGET_ADMIN_USER}."
    fi
    local auth_keys="${user_home}/.ssh/authorized_keys"

    if [[ ! -s "${auth_keys}" ]]; then
        log_fatal "Anti-Lockout: Missing or empty ${auth_keys}. Aborting SSH hardening."
    fi

    # --------------------------------------------------------------------------
    # 2. Deploy Hardened sshd_config.d Drop-In (00-hardening.conf for first-match-wins)
    # --------------------------------------------------------------------------
    local ssh_conf_dir="/etc/ssh/sshd_config.d"
    local ssh_dropin="${ssh_conf_dir}/00-hardening.conf"
    local legacy_dropin="${ssh_conf_dir}/99-hardening.conf"
    local main_sshd_config="/etc/ssh/sshd_config"

    mkdir -p "${ssh_conf_dir}"
    chmod "${PERM_CONFIG_DIR}" "${ssh_conf_dir}"

    backup_config_file "${main_sshd_config}"
    backup_config_file "${ssh_dropin}"

    if [[ -f "${legacy_dropin}" ]]; then
        log_info "Backing up and removing legacy drop-in ${legacy_dropin}..."
        backup_config_file "${legacy_dropin}"
        rm -f "${legacy_dropin}"
    fi

    # Ensure main sshd_config includes drop-ins at the top of file
    if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "${main_sshd_config}"; then
        log_info "Prepending Include directive to ${main_sshd_config}..."
        local temp_sshd
        temp_sshd="$(mktemp "${main_sshd_config}.XXXXXX")"
        {
            echo "Include /etc/ssh/sshd_config.d/*.conf"
            echo ""
            cat "${main_sshd_config}"
        } > "${temp_sshd}" && cat "${temp_sshd}" > "${main_sshd_config}"
        rm -f "${temp_sshd}"
    fi

    # Neutralize conflicting active directives in main config to avoid overriding drop-in
    sanitize_sshd_directives "${main_sshd_config}"

    # Clean conflicting directives in other drop-ins (e.g. 50-cloud-init.conf, 60-cloudimg-settings.conf)
    for other_conf in /etc/ssh/sshd_config.d/*.conf; do
        if [[ -f "${other_conf}" && "${other_conf}" != "${ssh_dropin}" ]]; then
            backup_config_file "${other_conf}"
            sanitize_sshd_directives "${other_conf}"
        fi
    done

    log_info "Writing hardened SSH configuration drop-in: ${ssh_dropin}..."
    render_ssh_hardening_dropin "${ssh_dropin}"
    chmod "${PERM_PUBLIC_CONFIG}" "${ssh_dropin}"

    # Ensure privilege separation directory exists for sshd syntax check (Ubuntu 24.04 socket activation nuance)
    if [[ ! -d /run/sshd ]]; then
        mkdir -p /run/sshd
        chmod "${PERM_CONFIG_DIR}" /run/sshd
    fi

    # Validate sshd configuration syntax
    log_info "Validating OpenSSH configuration syntax..."
    if ! sshd -t; then
        log_error "sshd syntax validation failed! Restoring backup..."
        restore_backup "${BACKUP_RUN_DIR}"
        log_fatal "Aborting due to sshd syntax error."
    fi
    log_success "OpenSSH syntax validated with 'sshd -t'."

    # Open TARGET_SSH_PORT in firewall BEFORE restarting SSH (Anti-Lockout Invariant)
    if command -v ufw &> /dev/null && ufw status | grep -qi "active"; then
        log_info "Pre-opening port ${TARGET_SSH_PORT} in UFW prior to SSH service reload..."
        ufw allow "${TARGET_SSH_PORT}/tcp" comment "Pre-open for SSH port migration" 2> /dev/null || true
    fi

    # --------------------------------------------------------------------------
    # 3. Service / Socket Activation Transition (rollback-on-failure)
    # --------------------------------------------------------------------------
    if [[ "${SSH_SOCKET_ACTIVATION}" == "true" ]]; then
        log_info "Migrating from ssh.socket activation to standard ssh.service on hardened port ${TARGET_SSH_PORT}..."
        systemctl disable --now ssh.socket 2> /dev/null || true
        systemctl mask ssh.socket 2> /dev/null || true
        systemctl daemon-reload
        if ! systemctl enable --now "${SSH_SERVICE_NAME}" || ! systemctl restart "${SSH_SERVICE_NAME}"; then
            log_error "Failed to enable/restart ${SSH_SERVICE_NAME}! Restoring SSH backup..."
            [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]] && restore_backup "${BACKUP_RUN_DIR}"
            log_fatal "Aborting Phase 2 due to ${SSH_SERVICE_NAME} enable/restart failure."
        fi
    else
        log_info "Restarting OpenSSH service (${SSH_SERVICE_NAME})..."
        systemctl daemon-reload
        if ! systemctl restart "${SSH_SERVICE_NAME}"; then
            log_error "Failed to restart ${SSH_SERVICE_NAME}! Restoring SSH backup..."
            [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]] && restore_backup "${BACKUP_RUN_DIR}"
            log_fatal "Aborting Phase 2 due to ${SSH_SERVICE_NAME} restart failure."
        fi
    fi

    # --------------------------------------------------------------------------
    # 4. Socket Audit Verification (rollback-on-failure)
    # --------------------------------------------------------------------------
    sleep "${SLEEP_STEP_SEC}"
    log_info "Verifying listening sockets for SSH..."

    if ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" &> /dev/null; then
        log_warn "Legacy SSH port ${PORT_SSH_DEFAULT} is still listening! Disabling and masking ssh.socket..."
        systemctl disable --now ssh.socket 2> /dev/null || true
        systemctl mask ssh.socket 2> /dev/null || true
        systemctl daemon-reload
        if ! systemctl restart "${SSH_SERVICE_NAME}"; then
            log_error "Failed to restart ${SSH_SERVICE_NAME} during port ${PORT_SSH_DEFAULT} cleanup! Restoring SSH backup..."
            [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]] && restore_backup "${BACKUP_RUN_DIR}"
            log_fatal "Aborting Phase 2 due to ${SSH_SERVICE_NAME} restart failure."
        fi
        sleep "${SLEEP_STEP_SEC}"

        if ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" &> /dev/null; then
            local port22_diag
            port22_diag="$(ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" || true)"
            log_error "Legacy SSH port ${PORT_SSH_DEFAULT} still occupied after retry! Restoring SSH backup..."
            [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]] && restore_backup "${BACKUP_RUN_DIR}"
            log_fatal "Verification Failed: Legacy SSH port ${PORT_SSH_DEFAULT} is still occupied after disabling ssh.socket: ${port22_diag}"
        fi
    fi

    if ! ss -tulpn | grep -E ":${TARGET_SSH_PORT}\b" &> /dev/null; then
        log_error "SSH is NOT listening on target port ${TARGET_SSH_PORT}! Restoring SSH backup..."
        [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]] && restore_backup "${BACKUP_RUN_DIR}"
        log_fatal "Verification Failed: SSH is NOT listening on target port ${TARGET_SSH_PORT}!"
    fi

    log_success "OpenSSH hardened: Listening on port ${TARGET_SSH_PORT} (legacy port ${PORT_SSH_DEFAULT} disabled)."
}
