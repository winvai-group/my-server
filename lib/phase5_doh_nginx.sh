#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase5_doh_nginx.sh
# Purpose: Phase 5 - Outgoing DoH DNS, Plaintext Port 53 WAN Block, MAC, Nginx Reverse Proxy.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"
# shellcheck source=lib/phase5_nginx.sh
source "${LIB_DIR}/phase5_nginx.sh"

_PHASE5_TMP_DOH_DIR=""

#######################################
# Cleans up temporary dnscrypt-proxy download directory created in Phase 5.
# Globals:
#   _PHASE5_TMP_DOH_DIR (read/write)
#######################################
cleanup_phase5_tmp_doh_dir() {
    if [[ -n "${_PHASE5_TMP_DOH_DIR:-}" && -d "${_PHASE5_TMP_DOH_DIR}" ]]; then
        rm -rf "${_PHASE5_TMP_DOH_DIR}"
        _PHASE5_TMP_DOH_DIR=""
    fi
}

#######################################
# Inserts a top-level TOML key/value line into dnscrypt-proxy.toml before the
# first TOML table header (e.g. [static]) so dnscrypt-proxy treats it as a
# global setting instead of nesting it under the last table.
# Arguments:
#   Path to dnscrypt-proxy.toml
#   Forwarding rules file path
#######################################
insert_dnscrypt_forwarding_rules() {
    local conf_path="$1"
    local rules_path="$2"
    local tmp_conf="${conf_path}.tmp"
    local line="forwarding_rules = '${rules_path}'"

    if grep -qF "${line}" "${conf_path}" 2> /dev/null; then
        return 0
    fi

    awk -v insert_line="${line}" '
        !inserted && /^[[:space:]]*\[/ {
            print insert_line
            print ""
            inserted = 1
        }
        { print }
        END {
            if (!inserted) {
                print insert_line
            }
        }
    ' "${conf_path}" > "${tmp_conf}"
    mv "${tmp_conf}" "${conf_path}"
}

verify_and_switch_doh_resolver() {
    local resolv_conf="${1:-/etc/resolv.conf}"

    # Wait for DoH resolver to initialize BEFORE overwriting /etc/resolv.conf
    # or applying outbound port 53 egress blocks (prevents DNS lockout).
    log_info "Verifying local DoH resolution on ${LOOPBACK_IPV4} prior to switching ${resolv_conf} and egress block..."
    local doh_ok=false
    for ((i = 1; i <= MAX_SERVICE_WAIT_ATTEMPTS; i++)); do
        if verify_dns_resolution "${LOOPBACK_IPV4}" "example.com" "" "${DIG_TIMEOUT_SEC}" 1; then
            doh_ok=true
            break
        fi
        sleep "${SLEEP_STEP_SEC}"
    done

    if [[ "${doh_ok}" != "true" ]]; then
        log_fatal "Local DoH resolver failed strict NOERROR+A/AAAA check via ${LOOPBACK_IPV4}. Aborting WITHOUT modifying ${resolv_conf} or applying outbound port 53 UFW egress block to prevent DNS lockout."
    fi
    log_success "Local DoH resolution verified via ${LOOPBACK_IPV4}."

    # Safely point /etc/resolv.conf to loopback DoH only after verification succeeded
    backup_config_file "${resolv_conf}"
    rm -f "${resolv_conf}"
    cat << EOF > "${resolv_conf}"
# linux-hardening-setup: Local DoH Loopback Resolver
nameserver ${LOOPBACK_IPV4}
options edns0 trust-ad
EOF
    chmod "${PERM_PUBLIC_CONFIG}" "${resolv_conf}"

    # Detect WAN interface for strict egress block
    local wan_iface
    wan_iface="$(detect_wan_interface)"
    log_info "Detected primary WAN egress interface: ${wan_iface}"

    # Block outbound plaintext DNS (Port 53) strictly on WAN interface via UFW
    log_info "Applying outbound port 53 plaintext block on interface ${wan_iface}..."
    apply_doh_egress_ufw_rules "${wan_iface}"
    log_success "Outbound plaintext DNS blocked on WAN (${wan_iface}). Loopback/containers preserved."
}

run_phase5_doh_nginx() {
    log_info "================================================================="
    log_info "PHASE 5: Outgoing DoH DNS, MAC, and Nginx Reverse Proxy"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 5.1 Outgoing DoH (dnscrypt-proxy) & Port 53 WAN Egress Block
    # --------------------------------------------------------------------------
    local dns_mode="${DNS_MODE:-${DEFAULT_DNS_MODE}}"
    log_info "DNS configuration mode: ${dns_mode}"

    wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
    local dns_pkg="bind9-dnsutils"
    if ! apt-cache show bind9-dnsutils &> /dev/null; then
        dns_pkg="dnsutils"
    fi
    local phase5_pkgs=("${dns_pkg}" "openssl")
    if [[ "${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}" == "true" ]]; then
        phase5_pkgs+=("nginx" "ssl-cert")
    fi
    DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
        -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" "${phase5_pkgs[@]}"

    if [[ "${dns_mode}" == "system-default" ]]; then
        log_info "DNS_MODE=system-default: preserving existing /etc/resolv.conf and WAN port 53 egress policy."
    else
        log_info "Configuring Outgoing DNS-over-HTTPS (DoH) via dnscrypt-proxy..."
        if apt-cache show dnscrypt-proxy &> /dev/null; then
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" dnscrypt-proxy
        fi

        # Upstream binary installation fallback if package is absent in current APT repositories
        if ! command -v dnscrypt-proxy &> /dev/null; then
            log_info "dnscrypt-proxy package not available in distro repositories. Installing upstream release (${DNSCRYPT_UPSTREAM_VERSION})..."
            _PHASE5_TMP_DOH_DIR="$(mktemp -d /tmp/dnscrypt-install.XXXXXX)"
            local tmp_doh_dir="${_PHASE5_TMP_DOH_DIR}"
            trap cleanup_phase5_tmp_doh_dir RETURN
            local arch="x86_64"
            local expected_sha256="${DNSCRYPT_SHA256_X86_64}"
            case "$(uname -m)" in
                x86_64 | amd64)
                    arch="x86_64"
                    expected_sha256="${DNSCRYPT_SHA256_X86_64}"
                    ;;
                aarch64 | arm64)
                    arch="arm64"
                    expected_sha256="${DNSCRYPT_SHA256_ARM64}"
                    ;;
                armv7l | armhf)
                    arch="arm"
                    expected_sha256="${DNSCRYPT_SHA256_ARM}"
                    ;;
                i386 | i686)
                    arch="i386"
                    expected_sha256="${DNSCRYPT_SHA256_I386}"
                    ;;
                *)
                    log_fatal "Unsupported CPU architecture '$(uname -m)' for upstream dnscrypt-proxy binary."
                    ;;
            esac
            local doh_tar="dnscrypt-proxy-linux_${arch}-${DNSCRYPT_UPSTREAM_VERSION}.tar.gz"
            local doh_url="https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/${DNSCRYPT_UPSTREAM_VERSION}/${doh_tar}"
            if curl -sSL -f --max-time "${APT_LOCK_TIMEOUT_SEC}" --connect-timeout "${CONNECT_TIMEOUT_SEC}" "${doh_url}" -o "${tmp_doh_dir}/${doh_tar}"; then
                if ! printf '%s  %s\n' "${expected_sha256}" "${tmp_doh_dir}/${doh_tar}" | sha256sum -c - &> /dev/null; then
                    rm -rf "${tmp_doh_dir}"
                    log_fatal "SHA-256 verification failed for ${doh_tar} downloaded from ${doh_url}!"
                fi
                log_success "SHA-256 checksum verified for ${doh_tar}."

                tar -xzf "${tmp_doh_dir}/${doh_tar}" -C "${tmp_doh_dir}"
                mkdir -p /usr/local/bin /usr/sbin /etc/dnscrypt-proxy
                cp -f "${tmp_doh_dir}/linux-${arch}/dnscrypt-proxy" /usr/local/bin/dnscrypt-proxy
                chmod "${PERM_EXEC_SCRIPT}" /usr/local/bin/dnscrypt-proxy
                ln -sf /usr/local/bin/dnscrypt-proxy /usr/sbin/dnscrypt-proxy

                if [[ ! -f /etc/systemd/system/dnscrypt-proxy.service ]]; then
                    backup_config_file /etc/systemd/system/dnscrypt-proxy.service
                    cat << 'EOF' > /etc/systemd/system/dnscrypt-proxy.service
[Unit]
Description=Encrypted/authenticated DNS proxy
Documentation=https://github.com/DNSCrypt/dnscrypt-proxy/wiki
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/dnscrypt-proxy -config /etc/dnscrypt-proxy/dnscrypt-proxy.toml
Restart=always
RestartSec=5s
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
StateDirectory=dnscrypt-proxy
CacheDirectory=dnscrypt-proxy

[Install]
WantedBy=multi-user.target
EOF
                    chmod "${PERM_PUBLIC_CONFIG}" /etc/systemd/system/dnscrypt-proxy.service
                    systemctl daemon-reload
                fi
            else
                cleanup_phase5_tmp_doh_dir
                log_fatal "Failed to download upstream dnscrypt-proxy release from ${doh_url}"
            fi
            cleanup_phase5_tmp_doh_dir
            trap - RETURN
        fi

        local dnscrypt_conf="/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
        backup_config_file "${dnscrypt_conf}"

        # Format upstream servers and bootstrap resolvers as TOML strings
        local doh_servers_formatted
        doh_servers_formatted="$(echo "${DOH_UPSTREAM_SERVERS}" | awk '{for(i=1;i<=NF;i++) printf "'\''%s'\''%s", $i, (i==NF?"":", ")}')"

        local bootstrap_formatted
        bootstrap_formatted="$(echo "${DOH_BOOTSTRAP_RESOLVERS}" | tr ',' ' ' | awk '{for(i=1;i<=NF;i++) printf "'\''%s'\''%s", $i, (i==NF?"":", ")}')"

        local dnscrypt_template="${LIB_DIR}/../templates/dnscrypt/dnscrypt-proxy.toml.template"
        if [[ ! -f "${dnscrypt_template}" ]]; then
            log_fatal "dnscrypt-proxy template not found at ${dnscrypt_template}"
        fi

        local esc_doh_servers esc_loopback esc_doh_port esc_bootstrap
        esc_doh_servers="$(escape_sed_replacement "${doh_servers_formatted}")"
        esc_loopback="$(escape_sed_replacement "${LOOPBACK_IPV4}")"
        esc_doh_port="$(escape_sed_replacement "${DOH_LISTEN_PORT}")"
        esc_bootstrap="$(escape_sed_replacement "${bootstrap_formatted}")"

        sed -e "s|{{DOH_SERVER_NAMES}}|${esc_doh_servers}|g" \
            -e "s|{{LOOPBACK_IPV4}}|${esc_loopback}|g" \
            -e "s|{{PORT_DNS_PLAINTEXT}}|${esc_doh_port}|g" \
            -e "s|{{DOH_BOOTSTRAP_RESOLVERS}}|${esc_bootstrap}|g" \
            "${dnscrypt_template}" > "${dnscrypt_conf}"

        # Configure forwarding_rules for DNS_MODE="split-dns"
        local forwarding_rules_file="/etc/dnscrypt-proxy/forwarding-rules.txt"
        if [[ "${dns_mode}" == "split-dns" && -n "${DNS_SPLIT_DOMAINS:-}" ]]; then
            backup_config_file "${forwarding_rules_file}"
            {
                echo "# linux-hardening-setup: split-dns forwarding rules"
                local pair split_dom split_ip
                for pair in ${DNS_SPLIT_DOMAINS}; do
                    split_dom="${pair%%:*}"
                    split_ip="${pair#*:}"
                    printf '%s %s\n' "${split_dom}" "${split_ip}"
                done
            } > "${forwarding_rules_file}"
            chmod "${PERM_PUBLIC_CONFIG}" "${forwarding_rules_file}"
            insert_dnscrypt_forwarding_rules "${dnscrypt_conf}" "${forwarding_rules_file}"
        fi

        if ! systemctl list-unit-files dnscrypt-proxy.socket &> /dev/null; then
            sed -i "s|^listen_addresses = \[\]|listen_addresses = ['${esc_loopback}:${esc_doh_port}']|" "${dnscrypt_conf}"
        fi

        chmod "${PERM_PUBLIC_CONFIG}" "${dnscrypt_conf}"

        # Clean integration with systemd-resolved
        if systemctl is-active --quiet systemd-resolved 2> /dev/null; then
            log_info "Configuring systemd-resolved stub listener to avoid port 53 collision..."
            local resolved_dropin_dir="/etc/systemd/resolved.conf.d"
            local resolved_dropin="${resolved_dropin_dir}/99-hardening.conf"
            mkdir -p "${resolved_dropin_dir}"
            backup_config_file "${resolved_dropin}"

            cat << EOF > "${resolved_dropin}"
[Resolve]
DNS=${LOOPBACK_IPV4}
DNSStubListener=no
EOF
            chmod "${PERM_PUBLIC_CONFIG}" "${resolved_dropin}"
            systemctl daemon-reload
            systemctl restart systemd-resolved
        fi

        # Configure socket override if dnscrypt-proxy.socket exists (Ubuntu socket activation)
        if systemctl list-unit-files dnscrypt-proxy.socket &> /dev/null; then
            local dnscrypt_socket_dropin="/etc/systemd/system/dnscrypt-proxy.socket.d/override.conf"
            mkdir -p "/etc/systemd/system/dnscrypt-proxy.socket.d"
            backup_config_file "${dnscrypt_socket_dropin}"
            cat << EOF > "${dnscrypt_socket_dropin}"
[Socket]
ListenStream=
ListenDatagram=
ListenStream=${LOOPBACK_IPV4}:${DOH_LISTEN_PORT}
ListenDatagram=${LOOPBACK_IPV4}:${DOH_LISTEN_PORT}
EOF
            chmod "${PERM_PUBLIC_CONFIG}" "${dnscrypt_socket_dropin}"
            systemctl daemon-reload
            systemctl restart dnscrypt-proxy.socket 2> /dev/null || true
        fi

        # Ensure dnscrypt-proxy waits for network-online.target on reboot so DoH TLS bootstrap
        # does not stall for 10+ seconds racing DHCP initialization
        local dnscrypt_unit_dropin_dir="/etc/systemd/system/dnscrypt-proxy.service.d"
        local dnscrypt_unit_dropin="${dnscrypt_unit_dropin_dir}/99-network-online.conf"
        mkdir -p "${dnscrypt_unit_dropin_dir}"
        backup_config_file "${dnscrypt_unit_dropin}"
        cat << 'EOF' > "${dnscrypt_unit_dropin}"
[Unit]
After=network-online.target
Wants=network-online.target
EOF
        chmod "${PERM_PUBLIC_CONFIG}" "${dnscrypt_unit_dropin}"
        systemctl daemon-reload 2> /dev/null || true

        # Disable dnscrypt-proxy-resolvconf.service if present to prevent systemctl invoke errors
        systemctl disable --now dnscrypt-proxy-resolvconf.service 2> /dev/null || true

        systemctl enable dnscrypt-proxy.service
        systemctl restart dnscrypt-proxy.service

        # Prevent NetworkManager from overwriting /etc/resolv.conf if active
        if systemctl is-active --quiet NetworkManager 2> /dev/null; then
            local nm_conf_dir="/etc/NetworkManager/conf.d"
            local nm_dns_conf="${nm_conf_dir}/99-hardening-dns.conf"
            mkdir -p "${nm_conf_dir}"
            backup_config_file "${nm_dns_conf}"
            cat << 'EOF' > "${nm_dns_conf}"
[main]
dns=none
EOF
            chmod "${PERM_PUBLIC_CONFIG}" "${nm_dns_conf}"
            systemctl reload NetworkManager 2> /dev/null || true
        fi

        verify_and_switch_doh_resolver "/etc/resolv.conf"
    fi # End DNS_MODE != system-default

    # --------------------------------------------------------------------------
    # 5.2 Mandatory Access Control (AppArmor) & Filesystem Security
    # --------------------------------------------------------------------------
    log_info "Verifying Mandatory Access Control (AppArmor) and hardening /dev/shm..."

    if command -v aa-status &> /dev/null; then
        log_info "AppArmor profiles active: $(aa-status --profiled 2> /dev/null || echo 'active')"
    fi

    # Harden /dev/shm mount options in /etc/fstab
    local fstab="${FSTAB_FILE:-/etc/fstab}"
    backup_config_file "${fstab}"
    if ! grep -Eq '^[[:space:]]*tmpfs[[:space:]]+/dev/shm' "${fstab}"; then
        append_line_safely "${fstab}" $'tmpfs\t/dev/shm\ttmpfs\tdefaults,nodev,nosuid,noexec\t0\t0'
        log_info "Appended hardened /dev/shm mount options to ${fstab}."
    else
        sed -i -E 's|^[[:space:]]*tmpfs[[:space:]]+/dev/shm.*|tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0|' "${fstab}"
    fi
    mount -o remount,nodev,nosuid,noexec /dev/shm 2> /dev/null || true
    log_success "/dev/shm hardened with nodev, nosuid, noexec."

    # Inspect /tmp
    log_info "Inspecting /tmp filesystem mount options..."
    local tmp_mount_opts
    tmp_mount_opts="$(mount | grep -E '\s/tmp\s' || echo 'standard root partition')"
    log_info "/tmp status: ${tmp_mount_opts}"

    # --------------------------------------------------------------------------
    # 5.3 Standard Reverse Proxy Installation: Nginx
    # --------------------------------------------------------------------------
    configure_nginx_reverse_proxy

    log_success "Phase 5 Outgoing DoH, MAC, and Nginx setup complete."
}
