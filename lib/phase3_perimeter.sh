#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase3_perimeter.sh
# Purpose: Phase 3 - Strict 3-Port Firewall Perimeter & Fail2ban with systemd.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

run_phase3_perimeter() {
    log_info "================================================================="
    log_info "PHASE 3: Network Perimeter (Strict 3-Port) & Fail2ban Protection"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 1. Configure Host Firewall (Strict 3-Port Policy)
    # --------------------------------------------------------------------------
    if [[ "${FIREWALL_TOOL}" == "ufw" ]]; then
        log_info "Configuring UFW (Uncomplicated Firewall backed by nftables)..."

        if ! command -v ufw &> /dev/null; then
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" ufw
        fi

        # Reset / default policy
        ufw --force reset > /dev/null 2>&1 || true
        ufw default deny incoming
        ufw default allow outgoing

        # Allow ONLY 3 external inbound TCP ports:
        # Port 80 (HTTP / ACME), Port 443 (HTTPS), Port TARGET_SSH_PORT (Rate-limited)
        log_info "Opening HTTP (${PORT_HTTP}/tcp) for ACME challenges and redirection..."
        ufw allow "${PORT_HTTP}/tcp" comment "Web HTTP / ACME"

        log_info "Opening HTTPS (${PORT_HTTPS}/tcp) for reverse proxy entrypoint..."
        ufw allow "${PORT_HTTPS}/tcp" comment "Web HTTPS TLS"

        log_info "Applying rate-limiting to hardened SSH port ${TARGET_SSH_PORT}/tcp..."
        ufw limit "${TARGET_SSH_PORT}/tcp" comment "Hardened SSH rate-limited"

        # Explicitly remove standard port 22
        ufw delete allow "${PORT_SSH_DEFAULT}/tcp" > /dev/null 2>&1 || true
        ufw delete limit "${PORT_SSH_DEFAULT}/tcp" > /dev/null 2>&1 || true
        ufw delete allow ssh > /dev/null 2>&1 || true

        # Enable UFW
        log_info "Enabling UFW with strict perimeter rules..."
        ufw --force enable
        log_success "UFW active with strict 3-port configuration."

    elif [[ "${FIREWALL_TOOL}" == "firewalld" ]]; then
        log_info "Configuring firewalld (backed by nftables)..."

        if ! command -v firewall-cmd &> /dev/null; then
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y firewalld
        fi

        systemctl enable --now firewalld

        local default_zone
        default_zone="$(firewall-cmd --get-default-zone 2> /dev/null || echo "public")"
        [[ -z "${default_zone}" ]] && default_zone="public"
        log_info "Active firewalld default zone detected: ${default_zone}"

        local target_zones=("${default_zone}")
        if [[ "${default_zone}" != "public" ]]; then
            target_zones+=("public")
        fi

        for z in "${target_zones[@]}"; do
            # Remove standard ssh service from target zone
            firewall-cmd --permanent --zone="${z}" --remove-service=ssh > /dev/null 2>&1 || true
            firewall-cmd --permanent --zone="${z}" --remove-port="${PORT_SSH_DEFAULT}/tcp" > /dev/null 2>&1 || true

            # Add HTTP and HTTPS
            firewall-cmd --permanent --zone="${z}" --add-port="${PORT_HTTP}/tcp"
            firewall-cmd --permanent --zone="${z}" --add-port="${PORT_HTTPS}/tcp"

            # Add rate-limited custom SSH port
            firewall-cmd --permanent --zone="${z}" --add-rich-rule="rule family='ipv4' port port='${TARGET_SSH_PORT}' protocol='tcp' limit value='${FW_SSH_RATE_LIMIT}' accept"
            firewall-cmd --permanent --zone="${z}" --add-rich-rule="rule family='ipv6' port port='${TARGET_SSH_PORT}' protocol='tcp' limit value='${FW_SSH_RATE_LIMIT}' accept" 2> /dev/null || true
        done

        firewall-cmd --reload
        log_success "firewalld active with strict 3-port configuration across zones: ${target_zones[*]}."
    fi

    # --------------------------------------------------------------------------
    # 2. Configure Fail2ban with systemd backend
    # --------------------------------------------------------------------------
    log_info "Configuring Fail2ban with systemd journald backend..."

    if [[ "${OS_FAMILY}" == "debian" ]]; then
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
        DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
            -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" fail2ban python3-systemd
        local banaction="ufw"
    else
        ensure_functional_dns
        fix_centos_stream_mirrors
        if ! rpm -q epel-release &> /dev/null; then
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" -y install epel-release 2> /dev/null || true
        fi
        if ! timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y fail2ban fail2ban-systemd fail2ban-firewalld 2> /dev/null; then
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y fail2ban 2> /dev/null || {
                enable_centos_stream_direct_mirrors
                "${PACKAGE_MANAGER}" clean expire-cache 2> /dev/null || true
                timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y fail2ban
            }
        fi
        local banaction="firewallcmd-rich-rules"
    fi

    local jail_conf="/etc/fail2ban/jail.local"
    backup_config_file "${jail_conf}"

    local template_file="${LIB_DIR}/../templates/fail2ban/jail.local.template"
    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Fail2ban jail template not found at ${template_file}"
    fi

    # Render template with variables
    sed -e "s|{{FAIL2BAN_BANTIME}}|${FAIL2BAN_BANTIME}|g" \
        -e "s|{{FAIL2BAN_FINDTIME}}|${FAIL2BAN_FINDTIME}|g" \
        -e "s|{{FAIL2BAN_MAXRETRY}}|${FAIL2BAN_MAXRETRY}|g" \
        -e "s|{{TARGET_SSH_PORT}}|${TARGET_SSH_PORT}|g" \
        -e "s|{{PORT_HTTP}}|${PORT_HTTP}|g" \
        -e "s|{{PORT_HTTPS}}|${PORT_HTTPS}|g" \
        -e "s|{{BANACTION}}|${banaction}|g" \
        "${template_file}" > "${jail_conf}"

    chmod "${PERM_PUBLIC_CONFIG}" "${jail_conf}"

    systemctl enable fail2ban
    systemctl restart fail2ban
    log_success "Fail2ban configured and restarted with systemd backend."

    # --------------------------------------------------------------------------
    # 3. Socket Audit for Internal Bindings
    # --------------------------------------------------------------------------
    log_info "Performing socket audit on external interfaces..."
    local unexpected_sockets
    unexpected_sockets="$(ss -tulpn | grep -E '0\.0\.0\.0:|:::|\*:' | grep -vE ":(${PORT_HTTP}|${PORT_HTTPS}|${TARGET_SSH_PORT})\b" || true)"

    if [[ -n "${unexpected_sockets}" ]]; then
        log_warn "Socket Audit: Detected additional listening services on wildcard addresses:"
        echo "${unexpected_sockets}" | while read -r line; do
            log_warn "  ${line}"
        done
        log_warn "Ensure internal backends bind strictly to loopback (${LOOPBACK_IPV4})!"
    else
        log_success "Socket Audit Passed: Wildcard listeners strictly restricted to designated ports."
    fi

    log_success "Phase 3 Network Perimeter hardening complete."
}
