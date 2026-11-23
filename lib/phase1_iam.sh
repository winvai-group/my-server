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

run_phase1_iam() {
    log_info "================================================================="
    log_info "PHASE 1: Base Initialization & Identity / Access Management (IAM)"
    log_info "================================================================="

    # Ensure baseline DNS resolution is fully functional prior to package operations
    ensure_functional_dns

    # Ensure sufficient swap is available to prevent OOM termination during heavy package operations
    ensure_sufficient_swap

    # Ensure no lingering egress policy blocks DNS resolution prior to Phase 5
    if command -v firewall-cmd &> /dev/null && firewall-cmd --state &> /dev/null; then
        if firewall-cmd --get-policies 2> /dev/null | grep -qw "egress-dns-block"; then
            log_info "Removing lingering egress DNS block policy prior to package operations..."
            firewall-cmd --permanent --delete-policy=egress-dns-block 2> /dev/null || true
            firewall-cmd --reload 2> /dev/null || true
        fi
    fi

    # --------------------------------------------------------------------------
    # 1. Package Upgrade & Automatic Security Updates
    # --------------------------------------------------------------------------
    log_info "Updating system packages and enabling unattended security updates..."

    if [[ "${OS_FAMILY}" == "debian" ]]; then
        fix_debian_archived_mirrors
        export NEEDRESTART_MODE=a
        export NEEDRESTART_SUSPEND=1

        # Prevent background update services from locking dpkg during installation
        systemctl stop unattended-upgrades.service apt-daily.service apt-daily.timer apt-daily-upgrade.service apt-daily-upgrade.timer 2> /dev/null || true

        # Wait for any active background apt locks to release
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"

        # Prevent daemon restarts (specifically sshd) from killing remote deployment sessions during package upgrades
        local policy_rc="/usr/sbin/policy-rc.d"
        local created_policy=false
        if [[ ! -f "${policy_rc}" ]]; then
            cat << 'EOF' > "${policy_rc}"
#!/bin/sh
exit 101
EOF
            chmod +x "${policy_rc}"
            created_policy=true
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

        if [[ "${created_policy}" == "true" ]]; then
            rm -f "${policy_rc}"
        fi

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

    elif [[ "${OS_FAMILY}" == "rhel" ]]; then
        # Ensure working DNS and repository mirrors
        ensure_functional_dns
        fix_centos_stream_mirrors

        # Wait for cloud-init if active to avoid lock collisions or service restarts
        if command -v cloud-init &> /dev/null; then
            log_info "Checking cloud-init completion status..."
            timeout "${CLOUD_INIT_TIMEOUT_SEC}s" cloud-init status --wait 2> /dev/null || true
            log_success "cloud-init status check completed."
        fi
        systemctl stop packagekit 2> /dev/null || true

        log_info "Ensuring EPEL repository is enabled on RHEL family..."
        if ! rpm -q epel-release &> /dev/null; then
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" -y install epel-release 2> /dev/null \
                || timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" -y install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${OS_VERSION_ID%%.*}.noarch.rpm" 2> /dev/null || true
        fi

        if command -v crb > /dev/null 2>&1; then
            crb enable 2> /dev/null || true
        fi
        if [[ "${PACKAGE_MANAGER}" == "dnf5" ]]; then
            dnf5 config-manager setopt crb.enabled=1 2> /dev/null || true
        else
            dnf config-manager --set-enabled crb 2> /dev/null || true
        fi

        local dnf_cmd="${PACKAGE_MANAGER}"

        # Resilient system upgrade with automated recovery and mirror fallback
        log_info "Upgrading system packages via ${dnf_cmd}..."
        if ! timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y upgrade; then
            log_warn "Standard upgrade attempt failed on ${OS_ID}. Refreshing DNS, validating mirrors, and retrying..."
            ensure_functional_dns
            fix_centos_stream_mirrors
            "${dnf_cmd}" clean expire-cache 2> /dev/null || true
            if ! timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y upgrade --refresh; then
                log_warn "Second upgrade attempt failed. Applying direct upstream mirror fallback..."
                ensure_functional_dns
                enable_centos_stream_direct_mirrors
                "${dnf_cmd}" clean all 2> /dev/null || true
                timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y upgrade || {
                    log_fatal "Package upgrade failed on ${OS_ID} after DNS recovery and mirror fallback."
                }
            fi
        fi

        # Core utilities and auto-update tooling
        local core_pkgs=(curl wget tar gawk sudo)
        if [[ "${PACKAGE_MANAGER}" == "dnf5" ]]; then
            core_pkgs+=(dnf5-plugin-automatic)
        else
            core_pkgs+=(dnf-automatic)
        fi

        log_info "Installing essential utilities and auto-update tooling: ${core_pkgs[*]}..."
        if ! timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y install "${core_pkgs[@]}"; then
            log_warn "Initial package installation failed. Retrying with refreshed DNS and cache..."
            ensure_functional_dns
            fix_centos_stream_mirrors
            "${dnf_cmd}" clean expire-cache 2> /dev/null || true
            if ! timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y install "${core_pkgs[@]}"; then
                enable_centos_stream_direct_mirrors
                "${dnf_cmd}" clean all 2> /dev/null || true
                timeout "${DNF_TIMEOUT_SEC}s" "${dnf_cmd}" -y install "${core_pkgs[@]}"
            fi
        fi

        if [[ "${PACKAGE_MANAGER}" == "dnf5" ]]; then
            local auto_conf="/etc/dnf/automatic.conf"
            if [[ ! -f "${auto_conf}" && -f "/usr/share/dnf5/dnf5-plugins/automatic.conf" ]]; then
                cp -f "/usr/share/dnf5/dnf5-plugins/automatic.conf" "${auto_conf}" 2> /dev/null || true
            fi
            if [[ -f "${auto_conf}" ]]; then
                backup_config_file "${auto_conf}"
                sed -i 's/^apply_updates = .*/apply_updates = yes/' "${auto_conf}" 2> /dev/null || true
                sed -i 's/^apply_updates[[:space:]]*=[[:space:]]*false/apply_updates = true/' "${auto_conf}" 2> /dev/null || true
            else
                backup_config_file "${auto_conf}"
                cat << 'EOF' > "${auto_conf}"
[commands]
apply_updates = true
download_updates = true
upgrade_type = default
EOF
                chmod "${PERM_PUBLIC_CONFIG}" "${auto_conf}"
            fi

            if systemctl list-unit-files dnf5-automatic.timer &> /dev/null; then
                systemctl enable --now dnf5-automatic.timer
            else
                systemctl enable --now "${AUTO_UPDATE_SERVICE}" 2> /dev/null || true
            fi
        else
            local auto_conf="/etc/dnf/automatic.conf"
            backup_config_file "${auto_conf}"
            sed -i 's/^apply_updates = .*/apply_updates = yes/' "${auto_conf}" 2> /dev/null || true

            if systemctl list-unit-files dnf-automatic-install.timer &> /dev/null; then
                systemctl enable --now dnf-automatic-install.timer
            elif systemctl list-unit-files dnf-automatic.timer &> /dev/null; then
                systemctl enable --now dnf-automatic.timer
            else
                systemctl enable --now "${AUTO_UPDATE_SERVICE}" 2> /dev/null || true
            fi
        fi
    fi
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

    # Apply root account security restrictions
    log_info "Applying root security restrictions and environment baseline..."
    if [[ -d "/root/.ssh" ]]; then
        chmod "${PERM_SSH_DIR}" "/root/.ssh"
        if [[ -f "/root/.ssh/authorized_keys" ]]; then
            chmod "${PERM_AUTH_KEYS}" "/root/.ssh/authorized_keys"
        fi
    fi
    if [[ ! -f "/root/.bashrc" ]]; then
        touch "/root/.bashrc"
        chmod "${PERM_PUBLIC_CONFIG}" "/root/.bashrc"
    fi
    if ! grep -q "umask 027" "/root/.bashrc"; then
        echo "umask 027" >> "/root/.bashrc"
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
            echo "${pubkey_to_add}" >> "${auth_keys}"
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

    # Configure sudoers drop-in
    local sudoers_dropin="/etc/sudoers.d/99-hardening-admin"
    backup_config_file "${sudoers_dropin}"
    cat << EOF > "${sudoers_dropin}"
# linux-hardening-setup: Administrative Privileges
${TARGET_ADMIN_USER} ALL=(ALL) NOPASSWD:ALL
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

    if [[ "${OS_FAMILY}" == "debian" ]]; then
        if systemctl list-unit-files systemd-timesyncd.service 2> /dev/null | grep -qw "systemd-timesyncd.service"; then
            systemctl enable --now systemd-timesyncd.service 2> /dev/null || true
        else
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" chrony
            systemctl enable --now chrony.service
        fi
    elif [[ "${OS_FAMILY}" == "rhel" ]]; then
        systemctl enable --now chronyd.service 2> /dev/null || true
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

    local short_hostname="${TARGET_HOSTNAME%%.*}"
    if ! grep -q " ${TARGET_HOSTNAME}" "${hosts_file}"; then
        echo "127.0.1.1 ${TARGET_HOSTNAME} ${short_hostname}" >> "${hosts_file}"
        log_info "Appended ${TARGET_HOSTNAME} mapping to ${hosts_file}."
    fi

    log_success "Phase 1 IAM and Base Initialization complete."
}
