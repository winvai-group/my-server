#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase4_kernel.sh
# Purpose: Phase 4 - Kernel Hardening via sysctl (Network, FS, BBR, Anti-Spoofing).
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

#######################################
# Disables Ubuntu apport crash reporter and deploys CIS core dump limits so
# fs.suid_dumpable=0 cannot be overridden by apport on boot or package upgrades.
# Globals:
#   APPORT_DEFAULT_FILE, COREDUMP_LIMITS_FILE, PERM_PUBLIC_CONFIG
#######################################
disable_apport_and_coredumps() {
    local apport_default="${APPORT_DEFAULT_FILE:-/etc/default/apport}"
    if [[ -f "${apport_default}" ]]; then
        log_info "Disabling Ubuntu Apport crash reporting in ${apport_default}..."
        backup_config_file "${apport_default}"
        if grep -Eq '^[[:space:]]*enabled=' "${apport_default}"; then
            sed -i -E 's/^[[:space:]]*enabled=.*/enabled=0/' "${apport_default}"
        else
            append_line_safely "${apport_default}" "enabled=0"
        fi
        chmod "${PERM_PUBLIC_CONFIG}" "${apport_default}"
    fi

    if command -v systemctl &> /dev/null; then
        local unit
        record_backup_marker "STATE" "apport.service"
        # Note: apport.service on Ubuntu 24.04/26.04 is a SysV-generated unit
        # that does not appear in 'systemctl list-unit-files', so stop/disable/mask directly.
        for unit in apport.service apport-autoreport.timer apport-autoreport.path apport-forward.socket; do
            systemctl stop "${unit}" 2> /dev/null || true
            systemctl disable "${unit}" 2> /dev/null || true
        done
        systemctl mask apport.service apport-autoreport.timer apport-autoreport.path 2> /dev/null || true
        systemctl daemon-reload 2> /dev/null || true
    fi
    if [[ -x /etc/init.d/apport ]]; then
        /etc/init.d/apport stop 2> /dev/null || true
    fi

    local coredump_limits="${COREDUMP_LIMITS_FILE:-/etc/security/limits.d/99-hardening-coredump.conf}"
    local coredump_dir
    coredump_dir="$(dirname "${coredump_limits}")"
    mkdir -p "${coredump_dir}"
    backup_config_file "${coredump_limits}"
    printf '* hard core 0\n' > "${coredump_limits}"
    chmod "${PERM_PUBLIC_CONFIG}" "${coredump_limits}"
    log_success "CIS core dump limit deployed at ${coredump_limits}."
}

run_phase4_kernel() {
    log_info "================================================================="
    log_info "PHASE 4: Kernel Parameter Hardening & Network Optimization"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 1. Enable TCP BBR Congestion Control Module
    # --------------------------------------------------------------------------
    log_info "Ensuring tcp_bbr kernel module is loaded for high-performance TCP..."
    modprobe tcp_bbr 2> /dev/null || true

    local bbr_mod_file="/etc/modules-load.d/bbr.conf"
    if [[ ! -f "${bbr_mod_file}" ]]; then
        backup_config_file "${bbr_mod_file}"
        echo "tcp_bbr" > "${bbr_mod_file}"
        chmod "${PERM_PUBLIC_CONFIG}" "${bbr_mod_file}"
    fi

    # --------------------------------------------------------------------------
    # 2. Determine RP Filter & Forwarding Strategy
    # --------------------------------------------------------------------------
    local ip_fwd_val="${SYSCTL_DISABLE}"
    local rp_filter_val="${RP_FILTER_STRICT}"

    if [[ "${ENABLE_IP_FORWARDING}" == "true" ]]; then
        log_info "IP forwarding requested. Setting loose rp_filter (2) and enabling ip_forward."
        ip_fwd_val="${SYSCTL_ENABLE}"
        rp_filter_val="${RP_FILTER_LOOSE}"
    elif [[ "${RP_FILTER_MODE}" == "loose" ]]; then
        log_info "Loose rp_filter explicitly requested in configuration."
        rp_filter_val="${RP_FILTER_LOOSE}"
    elif [[ "${RP_FILTER_MODE}" == "auto" ]]; then
        local iface_count
        iface_count="$(count_physical_interfaces)"
        if ((iface_count > 1)); then
            log_info "Detected ${iface_count} active interfaces (multi-homed/VMware). Selecting loose rp_filter (2) to prevent asymmetric packet drops."
            rp_filter_val="${RP_FILTER_LOOSE}"
        else
            log_info "Single network interface detected. Applying strict rp_filter (1)."
            rp_filter_val="${RP_FILTER_STRICT}"
        fi
    else
        log_info "Applying strict reverse path filtering (rp_filter=1)."
        rp_filter_val="${RP_FILTER_STRICT}"
    fi

    # --------------------------------------------------------------------------
    # 3. Deploy sysctl 99-zz-hardening.conf (sorts after 99-protect-links.conf)
    # --------------------------------------------------------------------------
    local legacy_sysctl_file="/etc/sysctl.d/99-hardening.conf"
    if [[ -f "${legacy_sysctl_file}" ]]; then
        backup_config_file "${legacy_sysctl_file}"
        rm -f "${legacy_sysctl_file}"
    fi
    local sysctl_file="/etc/sysctl.d/99-zz-hardening.conf"
    backup_config_file "${sysctl_file}"

    local template_file="${LIB_DIR}/../templates/sysctl/99-hardening.conf.template"
    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Sysctl template not found at ${template_file}"
    fi

    local esc_ip_fwd esc_rp_filter
    esc_ip_fwd="$(escape_sed_replacement "${ip_fwd_val}")"
    esc_rp_filter="$(escape_sed_replacement "${rp_filter_val}")"

    sed -e "s|{{IP_FORWARD}}|${esc_ip_fwd}|g" \
        -e "s|{{RP_FILTER}}|${esc_rp_filter}|g" \
        "${template_file}" > "${sysctl_file}"

    chmod "${PERM_PUBLIC_CONFIG}" "${sysctl_file}"

    # --------------------------------------------------------------------------
    # 4. Disable Apport & Enforce CIS Core Dump Restrictions Prior to sysctl
    # --------------------------------------------------------------------------
    disable_apport_and_coredumps

    # --------------------------------------------------------------------------
    # 5. Apply sysctl parameters
    # --------------------------------------------------------------------------
    log_info "Applying sysctl hardening parameters..."
    local sysctl_out=""
    if ! sysctl_out="$(sysctl --system 2>&1)"; then
        log_warn "sysctl --system reported warning(s)/error(s):"
        printf '%s\n' "${sysctl_out}" | tail -n 10 | while IFS= read -r line; do
            [[ -n "${line}" ]] && log_warn "  ${line}"
        done
        if ! sysctl -p "${sysctl_file}"; then
            log_warn "sysctl -p '${sysctl_file}' also reported non-zero status."
        fi
    fi

    # Verify key applied parameters
    local syncookies_active
    syncookies_active="$(sysctl -n net.ipv4.tcp_syncookies 2> /dev/null || echo "0")"
    if [[ "${syncookies_active}" == "1" ]]; then
        log_success "Kernel parameters applied successfully (SYN Cookies active)."
    else
        log_warn "Warning: net.ipv4.tcp_syncookies reported value: ${syncookies_active}"
    fi

    local suid_dumpable_active
    suid_dumpable_active="$(sysctl -n fs.suid_dumpable 2> /dev/null || echo "unknown")"
    if [[ "${suid_dumpable_active}" == "${SUID_DUMPABLE_DISABLE}" ]]; then
        log_success "Kernel core dump restriction active (fs.suid_dumpable = ${SUID_DUMPABLE_DISABLE})."
    elif is_container_env; then
        log_warn "Container environment prevented modifying fs.suid_dumpable (active: ${suid_dumpable_active})."
    else
        log_fatal "Verification Failed: fs.suid_dumpable is '${suid_dumpable_active}' (expected '${SUID_DUMPABLE_DISABLE}') after disabling apport.service."
    fi

    local protected_fifos_active
    protected_fifos_active="$(sysctl -n fs.protected_fifos 2> /dev/null || echo "unknown")"
    if [[ "${protected_fifos_active}" == "${PROTECTED_FIFOS_STRICT}" ]]; then
        log_success "Filesystem FIFO protection active (fs.protected_fifos = ${PROTECTED_FIFOS_STRICT})."
    elif is_container_env; then
        log_warn "Container environment prevented modifying fs.protected_fifos (active: ${protected_fifos_active})."
    else
        log_fatal "Verification Failed: fs.protected_fifos is '${protected_fifos_active}' (expected '${PROTECTED_FIFOS_STRICT}')."
    fi

    log_success "Phase 4 Kernel Hardening complete."
}
