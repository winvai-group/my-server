#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase1_iam.sh
# Purpose: Phase 1 - Base OS upgrades, auto-updates, admin IAM, timezone, NTP, hostname.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

_PHASE1_POLICY_RC_FILE="/usr/sbin/policy-rc.d"
_PHASE1_POLICY_RC_CREATED=false

#######################################
# Removes temporary /usr/sbin/policy-rc.d created during Phase 1 APT operations.
# Globals:
#   _PHASE1_POLICY_RC_FILE (read)
#   _PHASE1_POLICY_RC_CREATED (read/write)
#######################################
cleanup_phase1_policy_rc() {
    if [[ "${_PHASE1_POLICY_RC_CREATED:-false}" == "true" ]]; then
        rm -f "${_PHASE1_POLICY_RC_FILE}"
        _PHASE1_POLICY_RC_CREATED=false
    fi
}

#######################################
# Applies a pre-hashed password to TARGET_ADMIN_USER via chpasswd -e if set.
# Never logs or echoes the password hash.
# Arguments:
#   Target username
#   Optional pre-hashed password ($6$... or $y$...)
#######################################
apply_target_admin_password_hash() {
    local target_user="$1"
    local password_hash="${2:-}"

    if [[ -z "${password_hash}" ]]; then
        return 0
    fi

    log_info "Applying configured password hash for administrator '${target_user}'..."
    if ! printf '%s:%s\n' "${target_user}" "${password_hash}" | chpasswd -e; then
        log_fatal "Failed to apply configured password hash for administrator '${target_user}' via chpasswd -e."
    fi
    log_success "Password hash applied for '${target_user}'."
}

#######################################
# Anti-lockout guard before sudoers/SSH hardening: aborts if passwordless sudo
# is disabled and the admin account has a locked (L) or empty (NP) password.
# Arguments:
#   Target username
#   ALLOW_PASSWORDLESS_SUDO ("true" or "false")
#######################################
ensure_sudo_anti_lockout() {
    local target_user="$1"
    local allow_nopasswd="${2:-false}"

    if [[ "${allow_nopasswd}" == "true" ]]; then
        return 0
    fi

    local passwd_status
    passwd_status="$(passwd -S "${target_user}" 2> /dev/null | awk '{print $2}')"
    if [[ -z "${passwd_status}" || "${passwd_status}" == "L" || "${passwd_status}" == "LK" || "${passwd_status}" == "NP" ]]; then
        log_fatal "Anti-Lockout Safeguard: User '${target_user}' has password status '${passwd_status:-unknown}' (locked, empty, or unavailable) while ALLOW_PASSWORDLESS_SUDO='false'. Phase 2 disables root login, which would permanently lock out sudo! Either set TARGET_ADMIN_PASSWORD_HASH in server.conf, pre-set a password on '${target_user}', or set ALLOW_PASSWORDLESS_SUDO='true'."
    fi
}

run_phase1_iam() {
    log_info "================================================================="
    log_info "PHASE 1: Base Initialization & Identity / Access Management (IAM)"
    log_info "================================================================="

    # Ensure baseline DNS resolution is fully functional prior to package operations
    # shellcheck disable=SC2119
    ensure_functional_dns

    # Ensure sufficient swap is available to prevent OOM termination during heavy package operations
    ensure_sufficient_swap

    # --------------------------------------------------------------------------
    # 1. Package Upgrade & Automatic Security Updates
    # --------------------------------------------------------------------------
    log_info "Updating system packages and enabling unattended security updates..."

    export NEEDRESTART_MODE=a
    export NEEDRESTART_SUSPEND=1

    # Prevent background update services from locking dpkg during installation
    systemctl stop unattended-upgrades.service apt-daily.service apt-daily.timer apt-daily-upgrade.service apt-daily-upgrade.timer 2> /dev/null || true

    # Wait for any active background apt locks to release
    wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"

    # Prevent daemon restarts (specifically sshd) from killing remote deployment sessions during package upgrades
    _PHASE1_POLICY_RC_CREATED=false
    if [[ ! -f "${_PHASE1_POLICY_RC_FILE}" ]]; then
        cat << 'EOF' > "${_PHASE1_POLICY_RC_FILE}"
#!/bin/sh
exit 101
EOF
        chmod +x "${_PHASE1_POLICY_RC_FILE}"
        _PHASE1_POLICY_RC_CREATED=true
        trap cleanup_phase1_policy_rc RETURN
    fi

    DEBIAN_FRONTEND=noninteractive dpkg --configure -a 2> /dev/null || true
    timeout "${APT_TIMEOUT_SEC}s" apt-get -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" update -y
    DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get -y \
        -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" \
        -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade

    # Install security tooling, sudo, and auto-updater
    DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
        -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" \
        sudo unattended-upgrades apt-listchanges curl wget tar gawk

    cleanup_phase1_policy_rc
    trap - RETURN

    # Configure unattended-upgrades
    local auto_upgrades_file="/etc/apt/apt.conf.d/20auto-upgrades"
    backup_config_file "${auto_upgrades_file}"
    cat << 'EOF' > "${auto_upgrades_file}"
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    chmod "${PERM_PUBLIC_CONFIG}" "${auto_upgrades_file}"
    systemctl enable unattended-upgrades.service 2> /dev/null || true
    log_success "System packages updated and auto-security updates enabled."

    # --------------------------------------------------------------------------
    # 2. Provision Admin User & Authorized SSH Public Key
    # --------------------------------------------------------------------------
    resolve_target_admin_user "/etc/passwd"
    log_info "Provisioning hardened administrator account: ${TARGET_ADMIN_USER}..."

    if ! id "${TARGET_ADMIN_USER}" &> /dev/null; then
        log_info "Creating dedicated user ${TARGET_ADMIN_USER} with group ${ADMIN_GROUP}..."
        useradd -m -s /bin/bash -G "${ADMIN_GROUP}" "${TARGET_ADMIN_USER}"
    else
        log_info "User ${TARGET_ADMIN_USER} already exists; ensuring membership in ${ADMIN_GROUP}..."
        usermod -aG "${ADMIN_GROUP}" "${TARGET_ADMIN_USER}"
    fi

    apply_target_admin_password_hash "${TARGET_ADMIN_USER}" "${TARGET_ADMIN_PASSWORD_HASH:-}"

    # Apply root account security restrictions
    log_info "Applying root security restrictions and environment baseline..."
    if [[ -d "/root/.ssh" ]]; then
        chmod "${PERM_SSH_DIR}" "/root/.ssh"
        if [[ -f "/root/.ssh/authorized_keys" ]]; then
            chmod "${PERM_AUTH_KEYS}" "/root/.ssh/authorized_keys"
        fi
    fi
    if [[ ! -f "/root/.bashrc" ]]; then
        backup_config_file "/root/.bashrc"
        touch "/root/.bashrc"
        chmod "${PERM_PUBLIC_CONFIG}" "/root/.bashrc"
    fi
    if ! grep -q "umask 027" "/root/.bashrc"; then
        backup_config_file "/root/.bashrc"
        append_line_safely "/root/.bashrc" "umask 027"
    fi

    local user_home
    user_home="$(get_user_home "${TARGET_ADMIN_USER}")"
    if [[ -z "${user_home}" ]]; then
        log_fatal "Unable to resolve home directory for ${TARGET_ADMIN_USER}."
    fi
    local ssh_dir="${user_home}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"
    local user_group
    user_group="$(id -gn "${TARGET_ADMIN_USER}" 2> /dev/null || echo "${TARGET_ADMIN_USER}")"

    mkdir -p "${ssh_dir}"
    chmod "${PERM_SSH_DIR}" "${ssh_dir}"
    chown "${TARGET_ADMIN_USER}:${user_group}" "${ssh_dir}"

    backup_config_file "${auth_keys}"
    touch "${auth_keys}"
    chmod "${PERM_AUTH_KEYS}" "${auth_keys}"
    chown "${TARGET_ADMIN_USER}:${user_group}" "${auth_keys}"

    # Extract public key
    local pubkey_to_add=""
    if [[ -n "${TARGET_ADMIN_SSH_PUBKEY:-}" ]]; then
        pubkey_to_add="${TARGET_ADMIN_SSH_PUBKEY}"
    elif [[ -n "${TARGET_ADMIN_SSH_PUBKEY_FILE:-}" && -f "${TARGET_ADMIN_SSH_PUBKEY_FILE}" ]]; then
        pubkey_to_add="$(cat "${TARGET_ADMIN_SSH_PUBKEY_FILE}")"
    fi

    if [[ -n "${pubkey_to_add}" ]]; then
        # Check if already present
        if ! grep -Fxq "${pubkey_to_add}" "${auth_keys}" 2> /dev/null; then
            append_line_safely "${auth_keys}" "${pubkey_to_add}"
            log_info "Added designated SSH public key to ${auth_keys}."
        else
            log_info "Designated SSH public key already present in ${auth_keys}."
        fi
    fi

    # Verify key integrity
    if ! ssh-keygen -l -f "${auth_keys}" &> /dev/null; then
        log_fatal "Anti-Lockout Validation Failed: ${auth_keys} does not contain any valid public keys!"
    fi
    log_success "SSH public key verified in ${auth_keys}."

    # Configure sudoers drop-in (enforce anti-lockout password guard first)
    ensure_sudo_anti_lockout "${TARGET_ADMIN_USER}" "${ALLOW_PASSWORDLESS_SUDO:-false}"
    local sudoers_dropin="/etc/sudoers.d/99-hardening-admin"
    backup_config_file "${sudoers_dropin}"
    local sudo_rule="${TARGET_ADMIN_USER} ALL=(ALL:ALL) ALL"
    if [[ "${ALLOW_PASSWORDLESS_SUDO:-false}" == "true" ]]; then
        log_warn "ALLOW_PASSWORDLESS_SUDO=true: granting NOPASSWD:ALL to '${TARGET_ADMIN_USER}' (set 'false' for strict production CIS compliance)."
        sudo_rule="${TARGET_ADMIN_USER} ALL=(ALL:ALL) NOPASSWD:ALL"
    fi
    cat << EOF > "${sudoers_dropin}"
# linux-hardening-setup: Administrative Privileges
${sudo_rule}
Defaults:${TARGET_ADMIN_USER} !lecture, timestamp_timeout=15
EOF
    chmod "${PERM_SUDOERS_FILE}" "${sudoers_dropin}"
    if ! visudo -c -f "${sudoers_dropin}" &> /dev/null; then
        rm -f "${sudoers_dropin}"
        log_fatal "Syntax error detected in generated sudoers configuration!"
    fi
    log_success "Sudoers drop-in configured and validated for ${TARGET_ADMIN_USER}."

    # --------------------------------------------------------------------------
    # 3. Timezone & Active NTP Time Synchronization
    # --------------------------------------------------------------------------
    log_info "Configuring timezone (${TARGET_TIMEZONE}) and NTP synchronization..."
    timedatectl set-timezone "${TARGET_TIMEZONE}"

    if systemctl list-unit-files systemd-timesyncd.service 2> /dev/null | grep -qw "systemd-timesyncd.service"; then
        systemctl enable --now systemd-timesyncd.service 2> /dev/null || true
    else
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
        DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
            -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" chrony
        systemctl enable --now chrony.service
    fi

    timedatectl set-ntp true 2> /dev/null || true
    log_success "Timezone set to $(timedatectl show -p Timezone --value)."

    # --------------------------------------------------------------------------
    # 4. Hostname & /etc/hosts Safe Update
    # --------------------------------------------------------------------------
    log_info "Configuring FQDN hostname: ${TARGET_HOSTNAME}..."
    hostnamectl set-hostname "${TARGET_HOSTNAME}"

    local hosts_file="/etc/hosts"
    backup_config_file "${hosts_file}"
    update_hosts_file "${hosts_file}" "${TARGET_HOSTNAME}"
    log_info "Updated ${hosts_file} mapping for ${TARGET_HOSTNAME}."

    log_success "Phase 1 IAM and Base Initialization complete."
}

#######################################
# Safely updates a hosts file with a canonical 127.0.1.1 entry for the target
# hostname, repairing concatenated '<ip><host>127.0.1.1 ...' lines and ensuring
# trailing newlines prior to appending.
# Arguments:
#   Path to hosts file (e.g. /etc/hosts)
#   Target hostname / FQDN
#######################################
update_hosts_file() {
    local hosts_file="$1"
    local target_hostname="$2"

    if [[ -z "${target_hostname}" ]]; then
        log_fatal "update_hosts_file requires a non-empty target hostname."
    fi

    local short_hostname="${target_hostname%%.*}"
    local desired_line="127.0.1.1 ${target_hostname}"
    if [[ -n "${short_hostname}" && "${short_hostname}" != "${target_hostname}" ]]; then
        desired_line="127.0.1.1 ${target_hostname} ${short_hostname}"
    fi

    local hosts_dir
    hosts_dir="$(dirname "${hosts_file}")"
    if [[ ! -d "${hosts_dir}" ]]; then
        mkdir -p "${hosts_dir}"
    fi
    if [[ ! -f "${hosts_file}" ]]; then
        touch "${hosts_file}"
    fi

    local tmp_hosts
    tmp_hosts="$(mktemp "${hosts_file}.XXXXXX")"
    local replaced="false"
    local line=""

    while IFS= read -r line || [[ -n "${line}" ]]; do
        if [[ ! "${line}" =~ ^[[:space:]]*# ]] \
            && [[ ! "${line}" =~ ^[^#]*#.*127\.0\.1\.1 ]] \
            && [[ "${line}" =~ ^([[:space:]]*[^#[:space:]].*[^[:space:]])[[:space:]]*(127\.0\.1\.1([[:space:]]+.*)?)$ ]]; then
            local prefix_part="${BASH_REMATCH[1]}"
            printf '%s\n' "${prefix_part}" >> "${tmp_hosts}"
            if [[ "${replaced}" == "false" ]]; then
                printf '%s\n' "${desired_line}" >> "${tmp_hosts}"
                replaced="true"
            fi
            continue
        fi

        if [[ "${line}" =~ ^[[:space:]]*127\.0\.1\.1([[:space:]]+|$) ]]; then
            if [[ "${replaced}" == "false" ]]; then
                printf '%s\n' "${desired_line}" >> "${tmp_hosts}"
                replaced="true"
            fi
            continue
        fi

        printf '%s\n' "${line}" >> "${tmp_hosts}"
    done < "${hosts_file}"

    cat "${tmp_hosts}" > "${hosts_file}"
    rm -f "${tmp_hosts}"

    if [[ "${replaced}" == "false" ]]; then
        append_line_safely "${hosts_file}" "${desired_line}"
    fi
}
