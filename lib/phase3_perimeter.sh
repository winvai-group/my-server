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

#######################################
# Deploys or removes APT pin protection preventing iptables-persistent /
# netfilter-persistent from silently uninstalling UFW.
# Globals:
#   PROTECT_UFW_APT_PIN, DEFAULT_PROTECT_UFW_APT_PIN, APT_UFW_PIN_FILE,
#   PERM_PUBLIC_CONFIG
#######################################
deploy_ufw_apt_pin() {
    local protect_pin="${PROTECT_UFW_APT_PIN:-${DEFAULT_PROTECT_UFW_APT_PIN}}"
    local pin_file="${APT_UFW_PIN_FILE:-/etc/apt/preferences.d/99-hardening-firewall}"
    local pin_dir
    pin_dir="$(dirname "${pin_file}")"

    if [[ "${protect_pin}" == "true" ]]; then
        mkdir -p "${pin_dir}"
        backup_config_file "${pin_file}"
        cat << 'EOF' > "${pin_file}"
# linux-hardening-setup: Protect UFW from silent removal by conflicting firewall packages
Package: iptables-persistent netfilter-persistent
Pin: release *
Pin-Priority: -1
EOF
        chmod "${PERM_PUBLIC_CONFIG}" "${pin_file}"
        log_success "Deployed UFW APT protection pin at ${pin_file}."
    elif [[ -f "${pin_file}" ]]; then
        backup_config_file "${pin_file}"
        rm -f "${pin_file}"
        log_info "Removed UFW APT protection pin ${pin_file} (PROTECT_UFW_APT_PIN=false)."
    fi
}

#######################################
# Resolves whether Fail2ban Nginx jails should be enabled ("true" or "false").
# Globals:
#   FAIL2BAN_ENABLE_NGINX_JAILS, DEFAULT_FAIL2BAN_ENABLE_NGINX_JAILS,
#   ENABLE_HOST_NGINX, DEFAULT_ENABLE_HOST_NGINX
# Outputs:
#   "true" or "false" to stdout
#######################################
resolve_fail2ban_nginx_enabled() {
    local mode="${FAIL2BAN_ENABLE_NGINX_JAILS:-${DEFAULT_FAIL2BAN_ENABLE_NGINX_JAILS}}"
    local host_nginx="${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}"

    case "${mode}" in
        true) echo "true" ;;
        false) echo "false" ;;
        auto)
            if [[ "${host_nginx}" == "true" ]]; then
                echo "true"
            else
                echo "false"
            fi
            ;;
        *)
            log_fatal "Unsupported FAIL2BAN_ENABLE_NGINX_JAILS value: '${mode}'."
            ;;
    esac
}

#######################################
# Verifies that the configured Fail2ban banaction backend is installed and active
# prior to rendering /etc/fail2ban/jail.local.
# Arguments:
#   banaction string ("ufw", "nftables-multiport", or "iptables-multiport")
#######################################
verify_fail2ban_banaction_ready() {
    local banaction="$1"
    local action_dir="${FAIL2BAN_ACTION_DIR:-/etc/fail2ban/action.d}"

    case "${banaction}" in
        ufw)
            if ! command -v ufw &> /dev/null; then
                log_fatal "Fail2ban banaction='ufw' requested, but 'ufw' binary is not installed."
            fi
            if ! ufw status 2> /dev/null | grep -qi "Status: active"; then
                log_fatal "Fail2ban banaction='ufw' requested, but UFW firewall is not active."
            fi
            ;;
        nftables-multiport)
            if ! command -v nft &> /dev/null; then
                log_fatal "Fail2ban banaction='nftables-multiport' requested, but 'nft' binary is not installed."
            fi
            if [[ ! -f "${action_dir}/nftables.conf" ]]; then
                log_fatal "Fail2ban banaction='nftables-multiport' requested, but ${action_dir}/nftables.conf is missing."
            fi
            ;;
        iptables-multiport)
            if ! command -v iptables &> /dev/null; then
                log_fatal "Fail2ban banaction='iptables-multiport' requested, but 'iptables' binary is not installed."
            fi
            if [[ ! -f "${action_dir}/iptables-multiport.conf" ]]; then
                log_fatal "Fail2ban banaction='iptables-multiport' requested, but ${action_dir}/iptables-multiport.conf is missing."
            fi
            ;;
        *)
            log_fatal "Unsupported FAIL2BAN_BANACTION value: '${banaction}'."
            ;;
    esac
}

#######################################
# Renders templates/fail2ban/jail.local.template to target jail.local path.
# Arguments:
#   Destination jail.local file path
#   banaction value
#   nginx_jails_enabled ("true" or "false")
#######################################
render_fail2ban_jail_local() {
    local output_path="$1"
    local banaction="$2"
    local nginx_jails_enabled="$3"
    local template_file="${LIB_DIR}/../templates/fail2ban/jail.local.template"

    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Fail2ban jail template not found at ${template_file}"
    fi

    local esc_bantime esc_findtime esc_maxretry esc_ssh_port esc_http esc_https esc_banaction esc_nginx_enabled
    esc_bantime="$(escape_sed_replacement "${FAIL2BAN_BANTIME}")"
    esc_findtime="$(escape_sed_replacement "${FAIL2BAN_FINDTIME}")"
    esc_maxretry="$(escape_sed_replacement "${FAIL2BAN_MAXRETRY}")"
    esc_ssh_port="$(escape_sed_replacement "${TARGET_SSH_PORT}")"
    esc_http="$(escape_sed_replacement "${PORT_HTTP}")"
    esc_https="$(escape_sed_replacement "${PORT_HTTPS}")"
    esc_banaction="$(escape_sed_replacement "${banaction}")"
    esc_nginx_enabled="$(escape_sed_replacement "${nginx_jails_enabled}")"

    sed -e "s|{{FAIL2BAN_BANTIME}}|${esc_bantime}|g" \
        -e "s|{{FAIL2BAN_FINDTIME}}|${esc_findtime}|g" \
        -e "s|{{FAIL2BAN_MAXRETRY}}|${esc_maxretry}|g" \
        -e "s|{{TARGET_SSH_PORT}}|${esc_ssh_port}|g" \
        -e "s|{{PORT_HTTP}}|${esc_http}|g" \
        -e "s|{{PORT_HTTPS}}|${esc_https}|g" \
        -e "s|{{BANACTION}}|${esc_banaction}|g" \
        -e "s|{{FAIL2BAN_NGINX_ENABLED}}|${esc_nginx_enabled}|g" \
        "${template_file}" > "${output_path}"
}

#######################################
# Detects whether Phase 5 DoH plaintext DNS egress rules or dnscrypt-proxy
# are already active so isolated --phase 3 re-runs preserve them across reset.
# Globals:
#   PORT_DNS_PLAINTEXT
# Returns:
#   0 if DoH egress rules should be re-applied, 1 otherwise
#######################################
should_preserve_doh_egress() {
    if ufw status 2> /dev/null | grep -qE "^${PORT_DNS_PLAINTEXT}/(udp|tcp)\b.*\bDENY OUT\b" \
        || systemctl is-active --quiet dnscrypt-proxy 2> /dev/null \
        || systemctl is-active --quiet dnscrypt-proxy.socket 2> /dev/null; then
        return 0
    fi
    return 1
}

#######################################
# Reconciles UFW rules idempotently using comment prefix '${UFW_MANAGED_COMMENT_PREFIX}'.
# Removes obsolete lhs:-managed extra port rules while preserving all non-lhs:
# operator rules (e.g., WireGuard, custom app ports).
# Globals:
#   PORT_HTTP, PORT_HTTPS, PORT_SSH_DEFAULT, TARGET_SSH_PORT
#   UFW_EXTRA_TCP_PORTS, UFW_EXTRA_UDP_PORTS, UFW_MANAGED_COMMENT_PREFIX
#######################################
reconcile_ufw_rules() {
    local prefix="${UFW_MANAGED_COMMENT_PREFIX:-lhs:}"
    local desired_extra_specs=()
    local p
    for p in ${UFW_EXTRA_TCP_PORTS:-}; do
        desired_extra_specs+=("${p}/tcp")
    done
    for p in ${UFW_EXTRA_UDP_PORTS:-}; do
        desired_extra_specs+=("${p}/udp")
    done

    # Set default policies (fail-closed if ufw fails)
    if ! ufw default deny incoming; then
        log_fatal "ufw default deny incoming failed; aborting firewall perimeter reconfiguration."
    fi
    if ! ufw default allow outgoing; then
        log_fatal "ufw default allow outgoing failed; aborting firewall perimeter reconfiguration."
    fi

    # Prune obsolete lhs:-tagged extra rules (delete in descending rule number order)
    # and record existing non-lhs: unrestricted ALLOW IN rules so operator comments are preserved.
    local esc_prefix
    esc_prefix="$(printf '%s' "${prefix}" | sed -e 's/[][(){}.+*?^$|\\]/\\&/g')"
    local numbered_out=""
    numbered_out="$(ufw status numbered 2> /dev/null || true)"
    local operator_allow_specs=()
    if [[ -n "${numbered_out}" ]]; then
        local stale_nums=()
        local line num rule_spec
        while IFS= read -r line; do
            if [[ "${line}" =~ ^\[[[:space:]]*([0-9]+)\][[:space:]]+([^[:space:]]+)([[:space:]]+\(v6\))?[[:space:]]+ALLOW[[:space:]]+IN.*#[[:space:]]*${esc_prefix}[[:space:]]*extra-port[[:space:]]*$ ]]; then
                num="${BASH_REMATCH[1]}"
                rule_spec="${BASH_REMATCH[2]}"
                local keep=false
                local d
                for d in "${desired_extra_specs[@]:-}"; do
                    if [[ -n "${d}" && "${rule_spec}" == "${d}" ]]; then
                        keep=true
                        break
                    fi
                done
                if [[ "${keep}" == "false" ]]; then
                    stale_nums+=("${num}")
                fi
            elif [[ "${line}" =~ ^\[[[:space:]]*[0-9]+\][[:space:]]+([^[:space:]]+)([[:space:]]+\(v6\))?[[:space:]]+ALLOW[[:space:]]+IN[[:space:]]+Anywhere([[:space:]]+\(v6\))?([[:space:]]+#.*)?$ ]]; then
                rule_spec="${BASH_REMATCH[1]}"
                if [[ ! "${line}" =~ \#[[:space:]]*${esc_prefix}[[:space:]]*extra-port[[:space:]]*$ ]]; then
                    operator_allow_specs+=("${rule_spec}")
                fi
            fi
        done <<< "${numbered_out}"

        if [[ "${#stale_nums[@]}" -gt 0 ]]; then
            local idx
            for ((idx = ${#stale_nums[@]} - 1; idx >= 0; idx--)); do
                log_info "Removing obsolete managed UFW rule #${stale_nums[idx]}..."
                ufw --force delete "${stale_nums[idx]}" > /dev/null 2>&1 || true
            done
        fi
    fi

    # Apply baseline required inbound rules (idempotent under ufw)
    log_info "Ensuring HTTP (${PORT_HTTP}/tcp) rule for ACME challenges and redirection..."
    ufw allow "${PORT_HTTP}/tcp" comment "${prefix} Web HTTP / ACME" || log_fatal "Failed to allow ${PORT_HTTP}/tcp in UFW."

    log_info "Ensuring HTTPS (${PORT_HTTPS}/tcp) rule for reverse proxy entrypoint..."
    ufw allow "${PORT_HTTPS}/tcp" comment "${prefix} Web HTTPS TLS" || log_fatal "Failed to allow ${PORT_HTTPS}/tcp in UFW."

    log_info "Applying rate-limiting to hardened SSH port ${TARGET_SSH_PORT}/tcp..."
    ufw limit "${TARGET_SSH_PORT}/tcp" comment "${prefix} Hardened SSH rate-limited" || log_fatal "Failed to limit ${TARGET_SSH_PORT}/tcp in UFW."

    # Apply configured extra TCP/UDP ports/ranges with lhs: extra-port tag
    # Skip overwriting pre-existing non-lhs: operator rules matching the same spec.
    local spec op_spec has_op_rule
    for spec in "${desired_extra_specs[@]:-}"; do
        [[ -z "${spec}" ]] && continue
        has_op_rule=false
        for op_spec in "${operator_allow_specs[@]:-}"; do
            if [[ -n "${op_spec}" && "${op_spec}" == "${spec}" ]]; then
                has_op_rule=true
                break
            fi
        done
        if [[ "${has_op_rule}" == "true" ]]; then
            log_info "Preserving pre-existing operator UFW rule for ${spec} (skipping '${prefix} extra-port' comment overwrite)."
            continue
        fi
        log_info "Ensuring configured extra inbound UFW rule: ${spec}..."
        ufw allow "${spec}" comment "${prefix} extra-port" || log_fatal "Failed to allow extra port '${spec}' in UFW."
    done

    # Explicitly remove standard port 22 (hardened SSH invariant)
    ufw delete allow "${PORT_SSH_DEFAULT}/tcp" > /dev/null 2>&1 || true
    ufw delete limit "${PORT_SSH_DEFAULT}/tcp" > /dev/null 2>&1 || true
    ufw delete allow ssh > /dev/null 2>&1 || true
}

run_phase3_perimeter() {
    log_info "================================================================="
    log_info "PHASE 3: Network Perimeter (Strict 3-Port) & Fail2ban Protection"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 1. Configure Host Firewall (Reconcile or Explicit Strict-Reset) & APT Pinning
    # --------------------------------------------------------------------------
    local ufw_mode="${UFW_MODE:-${DEFAULT_UFW_MODE}}"
    local allow_reset="${UFW_ALLOW_DESTRUCTIVE_RESET:-${DEFAULT_UFW_ALLOW_DESTRUCTIVE_RESET}}"
    log_info "Configuring UFW (mode=${ufw_mode}, backed by nftables)..."

    if [[ "${ufw_mode}" == "strict-reset" && "${allow_reset}" != "true" ]]; then
        log_fatal_code "${EXIT_ERR_CONFIG}" "UFW_MODE='strict-reset' requires explicit UFW_ALLOW_DESTRUCTIVE_RESET='true'."
    fi

    if ! command -v ufw &> /dev/null; then
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
        DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
            -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" ufw
    fi

    deploy_ufw_apt_pin

    # Detect whether Phase 5 DoH egress rules are already active so isolated --phase 3 re-runs preserve them
    local preserve_doh_egress=false
    if should_preserve_doh_egress; then
        preserve_doh_egress=true
    fi

    # Snapshot existing UFW rules before modifying so rollback can restore them
    local ufw_state_file
    for ufw_state_file in /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules; do
        backup_config_file "${ufw_state_file}"
    done

    if [[ "${ufw_mode}" == "strict-reset" ]]; then
        log_warn "UFW_MODE=strict-reset with explicit UFW_ALLOW_DESTRUCTIVE_RESET=true: resetting all UFW rules."
        if ! ufw --force reset > /dev/null 2>&1; then
            log_fatal "ufw --force reset failed; aborting firewall perimeter reconfiguration."
        fi
    else
        log_info "UFW_MODE=reconcile: preserving non-'${UFW_MANAGED_COMMENT_PREFIX}' operator firewall rules."
    fi

    reconcile_ufw_rules

    # Enable UFW
    log_info "Enabling UFW perimeter rules..."
    if ! ufw --force enable; then
        log_fatal "ufw --force enable failed; aborting firewall perimeter reconfiguration."
    fi
    if [[ "${preserve_doh_egress}" == "true" && "${DNS_MODE:-${DEFAULT_DNS_MODE}}" != "system-default" ]]; then
        log_info "Preserving active Phase 5 DoH plaintext DNS egress block rules..."
        # shellcheck disable=SC2119
        apply_doh_egress_ufw_rules
    fi
    log_success "UFW active (mode=${ufw_mode})."

    # --------------------------------------------------------------------------
    # 2. Configure Fail2ban with systemd backend
    # --------------------------------------------------------------------------
    log_info "Configuring Fail2ban with systemd journald backend..."

    wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
    DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
        -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" fail2ban python3-systemd
    local banaction="${FAIL2BAN_BANACTION:-${DEFAULT_FAIL2BAN_BANACTION}}"
    verify_fail2ban_banaction_ready "${banaction}"

    local nginx_jails_enabled
    nginx_jails_enabled="$(resolve_fail2ban_nginx_enabled)"

    local jail_conf="/etc/fail2ban/jail.local"
    backup_config_file "${jail_conf}"
    render_fail2ban_jail_local "${jail_conf}" "${banaction}" "${nginx_jails_enabled}"
    chmod "${PERM_PUBLIC_CONFIG}" "${jail_conf}"

    # Ensure Nginx log paths exist only when Nginx Fail2ban jails are enabled
    if [[ "${nginx_jails_enabled}" == "true" ]]; then
        mkdir -p /var/log/nginx
        touch /var/log/nginx/error.log /var/log/nginx/access.log
    else
        log_info "Fail2ban Nginx jails disabled; skipping placeholder /var/log/nginx log files."
    fi

    systemctl enable fail2ban
    systemctl restart fail2ban
    if [[ "${nginx_jails_enabled}" == "true" ]]; then
        log_success "Fail2ban configured and restarted (banaction=${banaction}, systemd backend for sshd, file backend for Nginx)."
    else
        log_success "Fail2ban configured and restarted (banaction=${banaction}, systemd backend for sshd; Nginx jails disabled)."
    fi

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
