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
    # 3. Deploy sysctl 99-hardening.conf
    # --------------------------------------------------------------------------
    local sysctl_file="/etc/sysctl.d/99-hardening.conf"
    backup_config_file "${sysctl_file}"

    local template_file="${LIB_DIR}/../templates/sysctl/99-hardening.conf.template"
    if [[ ! -f "${template_file}" ]]; then
        log_fatal "Sysctl template not found at ${template_file}"
    fi

    sed -e "s|{{IP_FORWARD}}|${ip_fwd_val}|g" \
        -e "s|{{RP_FILTER}}|${rp_filter_val}|g" \
        "${template_file}" > "${sysctl_file}"

    chmod "${PERM_PUBLIC_CONFIG}" "${sysctl_file}"

    # --------------------------------------------------------------------------
    # 4. Apply sysctl parameters
    # --------------------------------------------------------------------------
    log_info "Applying sysctl hardening parameters..."
    sysctl --system > /dev/null 2>&1 || sysctl -p "${sysctl_file}"

    # Verify key applied parameters
    local syncookies_active
    syncookies_active="$(sysctl -n net.ipv4.tcp_syncookies 2> /dev/null || echo "0")"
    if [[ "${syncookies_active}" == "1" ]]; then
        log_success "Kernel parameters applied successfully (SYN Cookies active)."
    else
        log_warn "Warning: net.ipv4.tcp_syncookies reported value: ${syncookies_active}"
    fi

    log_success "Phase 4 Kernel Hardening complete."
}
