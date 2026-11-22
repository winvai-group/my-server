#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase2_ssh.sh
# Purpose: Phase 2 - OpenSSH Hardening, socket activation, SELinux registration.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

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
    # 2. SELinux Registration (RHEL / Fedora Family)
    # --------------------------------------------------------------------------
    if [[ "${OS_FAMILY}" == "rhel" ]]; then
        if command -v getenforce &>/dev/null && [[ "$(getenforce)" != "Disabled" ]]; then
            log_info "SELinux active. Registering SSH port ${TARGET_SSH_PORT} in policy..."
            if ! command -v semanage &>/dev/null; then
                timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y policycoreutils-python-utils
            fi

            # Check if port is already assigned to ssh_port_t
            if semanage port -l | grep -E "^ssh_port_t\s+tcp\s+.*(\b${TARGET_SSH_PORT}\b)" &>/dev/null; then
                log_info "Port ${TARGET_SSH_PORT} is already assigned to ssh_port_t."
            elif semanage port -l | grep -E "\btcp\s+.*(\b${TARGET_SSH_PORT}\b)" &>/dev/null; then
                log_warn "Port ${TARGET_SSH_PORT} assigned to another type. Modifying to ssh_port_t..."
                semanage port -m -t ssh_port_t -p tcp "${TARGET_SSH_PORT}"
            else
                semanage port -a -t ssh_port_t -p tcp "${TARGET_SSH_PORT}"
            fi
            log_success "SELinux policy updated for SSH port ${TARGET_SSH_PORT}."
        fi
    fi

    # --------------------------------------------------------------------------
    # 3. Deploy Hardened sshd_config.d Drop-In
    # --------------------------------------------------------------------------
    local ssh_conf_dir="/etc/ssh/sshd_config.d"
    local ssh_dropin="${ssh_conf_dir}/99-hardening.conf"
    local main_sshd_config="/etc/ssh/sshd_config"

    mkdir -p "${ssh_conf_dir}"
    chmod "${PERM_CONFIG_DIR}" "${ssh_conf_dir}"

    backup_config_file "${main_sshd_config}"
    backup_config_file "${ssh_dropin}"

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
    sed -i -E 's/^[[:space:]]*Port[[:space:]]+[0-9]+/#Port overridden by 99-hardening.conf/' "${main_sshd_config}" 2>/dev/null || true
    sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+yes/PasswordAuthentication no/' "${main_sshd_config}" 2>/dev/null || true
    sed -i -E 's/^[[:space:]]*PermitRootLogin[[:space:]]+yes/PermitRootLogin no/' "${main_sshd_config}" 2>/dev/null || true

    # Clean conflicting directives in other drop-ins (e.g. 50-cloud-init.conf)
    for other_conf in /etc/ssh/sshd_config.d/*.conf; do
        if [[ -f "${other_conf}" && "${other_conf}" != "${ssh_dropin}" ]]; then
            backup_config_file "${other_conf}"
            sed -i -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+yes/PasswordAuthentication no/' "${other_conf}" 2>/dev/null || true
            sed -i -E 's/^[[:space:]]*PermitRootLogin[[:space:]]+yes/PermitRootLogin no/' "${other_conf}" 2>/dev/null || true
            sed -i -E 's/^[[:space:]]*Port[[:space:]]+[0-9]+/#Port overridden by 99-hardening.conf/' "${other_conf}" 2>/dev/null || true
        fi
    done

    log_info "Writing hardened SSH configuration drop-in: ${ssh_dropin}..."
    cat << EOF > "${ssh_dropin}"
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
AllowUsers ${TARGET_ADMIN_USER}

# Security Limits & Session Parameters
MaxAuthTries ${SSH_MAX_AUTH_TRIES}
MaxSessions ${SSH_MAX_SESSIONS}
LoginGraceTime ${SSH_LOGIN_GRACE_TIME}
ClientAliveInterval ${SSH_CLIENT_ALIVE_INTERVAL}
ClientAliveCountMax ${SSH_CLIENT_ALIVE_COUNT_MAX}

# Forwarding Restrictions
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding yes

# HostKey / Protocol Integrity
StrictModes yes
UsePAM yes
EOF

    chmod "${PERM_PUBLIC_CONFIG}" "${ssh_dropin}"

    # Validate sshd configuration syntax
    log_info "Validating OpenSSH configuration syntax..."
    if ! sshd -t; then
        log_error "sshd syntax validation failed! Restoring backup..."
        restore_backup "${BACKUP_RUN_DIR}"
        log_fatal "Aborting due to sshd syntax error."
    fi
    log_success "OpenSSH syntax validated with 'sshd -t'."

    # Open TARGET_SSH_PORT in firewall BEFORE restarting SSH (Anti-Lockout Invariant)
    if command -v ufw &>/dev/null && ufw status | grep -qi "active"; then
        log_info "Pre-opening port ${TARGET_SSH_PORT} in UFW prior to SSH service reload..."
        ufw allow "${TARGET_SSH_PORT}/tcp" comment "Pre-open for SSH port migration" 2>/dev/null || true
    elif command -v firewall-cmd &>/dev/null && firewall-cmd --state &>/dev/null; then
        log_info "Pre-opening port ${TARGET_SSH_PORT} in firewalld prior to SSH service reload..."
        firewall-cmd --add-port="${TARGET_SSH_PORT}/tcp" 2>/dev/null || true
    fi

    # --------------------------------------------------------------------------
    # 4. Service / Socket Activation Transition
    # --------------------------------------------------------------------------
    if [[ "${SSH_SOCKET_ACTIVATION}" == "true" ]]; then
        log_info "Configuring systemd socket activation override for ssh.socket..."
        local socket_dropin_dir="/etc/systemd/system/ssh.socket.d"
        local socket_override="${socket_dropin_dir}/listen.conf"

        mkdir -p "${socket_dropin_dir}"
        backup_config_file "${socket_override}"

        cat << EOF > "${socket_override}"
# linux-hardening-setup: SSH Socket Activation Port Override
[Socket]
ListenStream=
ListenStream=0.0.0.0:${TARGET_SSH_PORT}
ListenStream=[::]:${TARGET_SSH_PORT}
EOF
        chmod "${PERM_PUBLIC_CONFIG}" "${socket_override}"

        log_info "Reloading systemd daemon and restarting ssh.socket..."
        systemctl daemon-reload
        systemctl restart ssh.socket
    else
        log_info "Restarting OpenSSH service (${SSH_SERVICE_NAME})..."
        systemctl daemon-reload
        systemctl restart "${SSH_SERVICE_NAME}"
    fi

    # --------------------------------------------------------------------------
    # 5. Socket Audit Verification
    # --------------------------------------------------------------------------
    sleep "${SLEEP_STEP_SEC}"
    log_info "Verifying listening sockets for SSH..."

    if ! ss -tulpn | grep -E ":${TARGET_SSH_PORT}\b" &>/dev/null; then
        log_fatal "Verification Failed: SSH is NOT listening on target port ${TARGET_SSH_PORT}!"
    fi

    if ss -tulpn | grep -E ":${PORT_SSH_DEFAULT}\b" &>/dev/null; then
        log_warn "Legacy SSH port ${PORT_SSH_DEFAULT} is still listening! Investigating socket vs service..."
        # In case both socket and service were active, ensure service is reloaded
        systemctl stop ssh.service 2>/dev/null || true
        systemctl restart ssh.socket 2>/dev/null || true
    fi

    log_success "OpenSSH hardened: Listening on port ${TARGET_SSH_PORT} (legacy port ${PORT_SSH_DEFAULT} disabled)."
}
