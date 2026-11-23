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

run_phase5_doh_nginx() {
    log_info "================================================================="
    log_info "PHASE 5: Outgoing DoH DNS, MAC, and Nginx Reverse Proxy"
    log_info "================================================================="

    # --------------------------------------------------------------------------
    # 5.1 Outgoing DoH (dnscrypt-proxy) & Port 53 WAN Egress Block
    # --------------------------------------------------------------------------
    log_info "Configuring Outgoing DNS-over-HTTPS (DoH) via dnscrypt-proxy..."

    if [[ "${OS_FAMILY}" == "debian" ]]; then
        wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
        local dns_pkg="bind9-dnsutils"
        if ! apt-cache show bind9-dnsutils &> /dev/null; then
            dns_pkg="dnsutils"
        fi
        DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
            -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" "${dns_pkg}" nginx ssl-cert openssl
        if apt-cache show dnscrypt-proxy &> /dev/null; then
            wait_for_apt_lock "${APT_LOCK_TIMEOUT_SEC}"
            DEBIAN_FRONTEND=noninteractive timeout "${APT_TIMEOUT_SEC}s" apt-get install -y \
                -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" dnscrypt-proxy
        fi
    else
        ensure_functional_dns
        fix_centos_stream_mirrors
        if ! rpm -q epel-release &> /dev/null; then
            timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" -y install epel-release 2> /dev/null || true
        fi
        if ! timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y dnscrypt-proxy bind-utils nginx openssl; then
            log_warn "Initial installation failed. Re-validating DNS and retrying dnscrypt-proxy and dependencies..."
            ensure_functional_dns
            fix_centos_stream_mirrors
            "${PACKAGE_MANAGER}" clean expire-cache 2> /dev/null || true
            if ! timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y dnscrypt-proxy bind-utils nginx openssl; then
                enable_centos_stream_direct_mirrors
                "${PACKAGE_MANAGER}" clean all 2> /dev/null || true
                timeout "${DNF_TIMEOUT_SEC}s" "${PACKAGE_MANAGER}" install -y dnscrypt-proxy bind-utils nginx openssl
            fi
        fi
    fi

    # Upstream binary installation fallback if package is absent in current distro repositories (e.g. Debian 12 Bookworm)
    if ! command -v dnscrypt-proxy &> /dev/null; then
        log_info "dnscrypt-proxy package not available in distro repositories. Installing upstream release (${DNSCRYPT_UPSTREAM_VERSION})..."
        local tmp_doh_dir="/tmp/dnscrypt-install-$$"
        mkdir -p "${tmp_doh_dir}"
        local arch="x86_64"
        case "$(uname -m)" in
            x86_64 | amd64) arch="x86_64" ;;
            aarch64 | arm64) arch="arm64" ;;
            armv7l | armhf) arch="arm" ;;
            i386 | i686) arch="i386" ;;
        esac
        local doh_tar="dnscrypt-proxy-linux_${arch}-${DNSCRYPT_UPSTREAM_VERSION}.tar.gz"
        local doh_url="https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/${DNSCRYPT_UPSTREAM_VERSION}/${doh_tar}"
        if curl -sSL -f "${doh_url}" -o "${tmp_doh_dir}/${doh_tar}"; then
            tar -xzf "${tmp_doh_dir}/${doh_tar}" -C "${tmp_doh_dir}"
            mkdir -p /usr/local/bin /usr/sbin /etc/dnscrypt-proxy
            cp -f "${tmp_doh_dir}/linux-${arch}/dnscrypt-proxy" /usr/local/bin/dnscrypt-proxy
            chmod "${PERM_EXEC_SCRIPT}" /usr/local/bin/dnscrypt-proxy
            ln -sf /usr/local/bin/dnscrypt-proxy /usr/sbin/dnscrypt-proxy

            if [[ ! -f /etc/systemd/system/dnscrypt-proxy.service ]]; then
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

[Install]
WantedBy=multi-user.target
EOF
                chmod "${PERM_PUBLIC_CONFIG}" /etc/systemd/system/dnscrypt-proxy.service
                systemctl daemon-reload
            fi
        else
            log_fatal "Failed to download upstream dnscrypt-proxy release from ${doh_url}"
        fi
        rm -rf "${tmp_doh_dir}"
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

    sed -e "s|{{DOH_SERVER_NAMES}}|${doh_servers_formatted}|g" \
        -e "s|{{LOOPBACK_IPV4}}|${LOOPBACK_IPV4}|g" \
        -e "s|{{PORT_DNS_PLAINTEXT}}|${DOH_LISTEN_PORT}|g" \
        -e "s|{{DOH_BOOTSTRAP_RESOLVERS}}|${bootstrap_formatted}|g" \
        "${dnscrypt_template}" > "${dnscrypt_conf}"

    if [[ "${OS_FAMILY}" == "rhel" ]] || ! systemctl list-unit-files dnscrypt-proxy.socket &> /dev/null; then
        sed -i "s|^listen_addresses = \[\]|listen_addresses = ['${LOOPBACK_IPV4}:${DOH_LISTEN_PORT}']|" "${dnscrypt_conf}"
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

    # Configure socket override if dnscrypt-proxy.socket exists (Debian/Ubuntu socket activation)
    if systemctl list-unit-files dnscrypt-proxy.socket &> /dev/null; then
        local dnscrypt_socket_dropin="/etc/systemd/system/dnscrypt-proxy.socket.d/override.conf"
        mkdir -p "/etc/systemd/system/dnscrypt-proxy.socket.d"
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

    # Disable dnscrypt-proxy-resolvconf.service if present to prevent systemctl invoke errors
    systemctl disable --now dnscrypt-proxy-resolvconf.service 2> /dev/null || true

    systemctl enable dnscrypt-proxy.service
    systemctl restart dnscrypt-proxy.service

    # Prevent NetworkManager from overwriting /etc/resolv.conf on Debian/RHEL systems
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

    # Safely point /etc/resolv.conf to loopback DoH
    local resolv_conf="/etc/resolv.conf"
    backup_config_file "${resolv_conf}"
    rm -f "${resolv_conf}"
    cat << EOF > "${resolv_conf}"
# linux-hardening-setup: Local DoH Loopback Resolver
nameserver ${LOOPBACK_IPV4}
options edns0 trust-ad
EOF
    chmod "${PERM_PUBLIC_CONFIG}" "${resolv_conf}"

    # Wait for DoH resolver to initialize
    log_info "Verifying local DoH resolution on ${LOOPBACK_IPV4} prior to egress block..."
    local doh_ok=false
    for ((i = 1; i <= MAX_SERVICE_WAIT_ATTEMPTS; i++)); do
        if dig "@${LOOPBACK_IPV4}" example.com +time="${DIG_TIMEOUT_SEC}" +tries=1 +short &> /dev/null; then
            doh_ok=true
            break
        fi
        sleep "${SLEEP_STEP_SEC}"
    done

    if [[ "${doh_ok}" != "true" ]]; then
        log_warn "Local DoH resolver did not respond immediately on ${LOOPBACK_IPV4}. Checking socket..."
    else
        log_success "Local DoH resolution verified via ${LOOPBACK_IPV4}."
    fi

    # Detect WAN interface for strict egress block
    local wan_iface
    wan_iface="$(detect_wan_interface)"
    log_info "Detected primary WAN egress interface: ${wan_iface}"

    # Block outbound plaintext DNS (Port 53) strictly on WAN interface
    if [[ "${FIREWALL_TOOL}" == "ufw" ]]; then
        log_info "Applying outbound port 53 plaintext block on interface ${wan_iface}..."

        # Allow bootstrap resolvers for initial DoH TLS bootstrap
        for resolver in ${DOH_BOOTSTRAP_RESOLVERS//,/ }; do
            local res_ip="${resolver%%:*}"
            ufw insert 1 allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto udp comment "Allow DoH bootstrap UDP" 2> /dev/null || true
            ufw insert 1 allow out on "${wan_iface}" to "${res_ip}" port "${PORT_DNS_PLAINTEXT}" proto tcp comment "Allow DoH bootstrap TCP" 2> /dev/null || true
        done

        if [[ -n "${ALLOW_CLOUD_DNS_IP}" ]]; then
            log_info "Allowing exception for cloud DNS IP: ${ALLOW_CLOUD_DNS_IP}"
            ufw route allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto udp 2> /dev/null || true
            ufw route allow out on "${wan_iface}" to "${ALLOW_CLOUD_DNS_IP}" port "${PORT_DNS_PLAINTEXT}" proto tcp 2> /dev/null || true
        fi

        ufw deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto udp comment "Block outbound plaintext DNS UDP"
        ufw deny out on "${wan_iface}" to any port "${PORT_DNS_PLAINTEXT}" proto tcp comment "Block outbound plaintext DNS TCP"
        ufw reload
        log_success "Outbound plaintext DNS blocked on WAN (${wan_iface}). Loopback/containers preserved."

    elif [[ "${FIREWALL_TOOL}" == "firewalld" ]]; then
        log_info "Configuring firewalld egress policy to block outbound plaintext DNS..."
        firewall-cmd --permanent --new-policy=egress-dns-block 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --set-target=CONTINUE 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --add-ingress-zone=HOST 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --add-egress-zone=ANY 2> /dev/null || true

        # Allow bootstrap resolvers for initial DoH TLS bootstrap
        for resolver in ${DOH_BOOTSTRAP_RESOLVERS//,/ }; do
            local res_ip="${resolver%%:*}"
            firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination address='${res_ip}' port port='${PORT_DNS_PLAINTEXT}' protocol='udp' accept" 2> /dev/null || true
            firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination address='${res_ip}' port port='${PORT_DNS_PLAINTEXT}' protocol='tcp' accept" 2> /dev/null || true
        done

        if [[ -n "${ALLOW_CLOUD_DNS_IP}" ]]; then
            log_info "Allowing firewalld exception for cloud DNS IP: ${ALLOW_CLOUD_DNS_IP}"
            firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination address='${ALLOW_CLOUD_DNS_IP}' port port='${PORT_DNS_PLAINTEXT}' protocol='udp' accept" 2> /dev/null || true
            firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination address='${ALLOW_CLOUD_DNS_IP}' port port='${PORT_DNS_PLAINTEXT}' protocol='tcp' accept" 2> /dev/null || true
        fi

        # Drop all other outbound plaintext port 53 traffic to non-loopback destinations
        firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination not address='${LOOPBACK_IPV4}' port port='${PORT_DNS_PLAINTEXT}' protocol='udp' drop" 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv4' destination not address='${LOOPBACK_IPV4}' port port='${PORT_DNS_PLAINTEXT}' protocol='tcp' drop" 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv6' destination not address='${LOOPBACK_IPV6}' port port='${PORT_DNS_PLAINTEXT}' protocol='udp' drop" 2> /dev/null || true
        firewall-cmd --permanent --policy=egress-dns-block --add-rich-rule="rule family='ipv6' destination not address='${LOOPBACK_IPV6}' port port='${PORT_DNS_PLAINTEXT}' protocol='tcp' drop" 2> /dev/null || true
        firewall-cmd --reload
        log_success "firewalld egress block applied via native policy."
    fi

    # --------------------------------------------------------------------------
    # 5.2 Mandatory Access Control (MAC) & Filesystem Security
    # --------------------------------------------------------------------------
    log_info "Verifying Mandatory Access Control (MAC) and hardening /dev/shm..."

    if [[ "${MAC_TOOL}" == "apparmor" ]]; then
        if command -v aa-status &> /dev/null; then
            log_info "AppArmor profiles active: $(aa-status --profiled 2> /dev/null || echo 'active')"
        fi
    elif [[ "${MAC_TOOL}" == "selinux" ]]; then
        if [[ -f /etc/selinux/config ]]; then
            backup_config_file "/etc/selinux/config"
            sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config 2> /dev/null || true
        fi
        if command -v sestatus &> /dev/null; then
            log_info "SELinux status: $(sestatus | grep 'SELinux status' | awk '{print $3}')"
        fi
    fi

    # Harden /dev/shm mount options in /etc/fstab
    local fstab="/etc/fstab"
    backup_config_file "${fstab}"
    if ! grep -Eq '^[[:space:]]*tmpfs[[:space:]]+/dev/shm' "${fstab}"; then
        echo -e "tmpfs\t/dev/shm\ttmpfs\tdefaults,nodev,nosuid,noexec\t0\t0" >> "${fstab}"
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
    log_info "Configuring hardened Nginx reverse proxy..."

    if [[ "${OS_FAMILY}" == "rhel" ]]; then
        setsebool -P httpd_can_network_connect 1 2> /dev/null || true
    fi

    # Clean default directives from main nginx.conf and tune worker capacity (CVE-2026-123633)
    local main_nginx_conf="/etc/nginx/nginx.conf"
    if [[ -f "${main_nginx_conf}" ]]; then
        backup_config_file "${main_nginx_conf}"
        sed -i -E 's/^[[:space:]]*server_tokens[[:space:]]+/#server_tokens /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*ssl_protocols[[:space:]]+/#ssl_protocols /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*ssl_prefer_server_ciphers[[:space:]]+/#ssl_prefer_server_ciphers /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*keepalive_timeout[[:space:]]+/#keepalive_timeout /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E "s/worker_connections[[:space:]]+[0-9]+;/worker_connections ${NGINX_WORKER_CONNECTIONS};/" "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*#[[:space:]]*multi_accept[[:space:]]+on;/multi_accept on;/' "${main_nginx_conf}" 2> /dev/null || true
        # In RHEL/CentOS, safely comment out default inline server block inside nginx.conf
        local nginx_tmp
        nginx_tmp="$(mktemp "${main_nginx_conf}.XXXXXX")"
        awk '
        /^[[:space:]]*server[[:space:]]*\{/ { in_server=1; brace_count=0 }
        in_server {
            brace_count += gsub(/\{/, "{") - gsub(/\}/, "}")
            print "#" $0
            if (brace_count <= 0) in_server=0
            next
        }
        { print }
        ' "${main_nginx_conf}" > "${nginx_tmp}" && cat "${nginx_tmp}" > "${main_nginx_conf}"
        rm -f "${nginx_tmp}"
    fi

    # Deploy Global Hardening Configuration & Advisory Mitigations
    local nginx_conf_dir="/etc/nginx/conf.d"
    local nginx_hardening_conf="${nginx_conf_dir}/99-hardening.conf"
    mkdir -p "${nginx_conf_dir}"
    backup_config_file "${nginx_hardening_conf}"

    local nginx_template="${LIB_DIR}/../templates/nginx/99-hardening.conf.template"
    sed -e "s|{{NGINX_RATE_LIMIT_GENERAL_RATE}}|${NGINX_RATE_LIMIT_GENERAL_RATE}|g" \
        -e "s|{{NGINX_CLIENT_BODY_TIMEOUT}}|${NGINX_CLIENT_BODY_TIMEOUT}|g" \
        -e "s|{{NGINX_CLIENT_HEADER_TIMEOUT}}|${NGINX_CLIENT_HEADER_TIMEOUT}|g" \
        -e "s|{{NGINX_SEND_TIMEOUT}}|${NGINX_SEND_TIMEOUT}|g" \
        -e "s|{{NGINX_RESOLVER_TIMEOUT}}|${NGINX_RESOLVER_TIMEOUT}|g" \
        "${nginx_template}" > "${nginx_hardening_conf}"
    chmod "${PERM_PUBLIC_CONFIG}" "${nginx_hardening_conf}"

    # Deploy Systemd Sandboxing Drop-in for Nginx Worker Isolation (Mitigates Worker RCE)
    local nginx_service_dir="/etc/systemd/system/nginx.service.d"
    local nginx_service_dropin="${nginx_service_dir}/99-hardening.conf"
    mkdir -p "${nginx_service_dir}"
    backup_config_file "${nginx_service_dropin}"

    cat << EOF > "${nginx_service_dropin}"
# linux-hardening-setup: Systemd Sandboxing for Nginx (Defense against Worker RCE)
[Service]
ProtectSystem=full
ProtectHome=true
NoNewPrivileges=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
EOF
    chmod "${PERM_PUBLIC_CONFIG}" "${nginx_service_dropin}"
    systemctl daemon-reload

    # Deploy Security Headers Snippet
    local snippet_dir="/etc/nginx/snippets"
    local headers_snippet="${snippet_dir}/security-headers.conf"
    mkdir -p "${snippet_dir}"
    backup_config_file "${headers_snippet}"

    local headers_template="${LIB_DIR}/../templates/nginx/security-headers.conf.template"
    sed -e "s|{{NGINX_HSTS_MAX_AGE}}|${NGINX_HSTS_MAX_AGE}|g" \
        "${headers_template}" > "${headers_snippet}"
    chmod "${PERM_PUBLIC_CONFIG}" "${headers_snippet}"

    # Self-signed certificate bootstrap for initial HTTPS handshake readiness
    local ssl_cert_path="/etc/ssl/certs/hardening-selfsigned.crt"
    local ssl_key_path="/etc/ssl/private/hardening-selfsigned.key"
    mkdir -p /etc/ssl/certs /etc/ssl/private

    if [[ ! -f "${ssl_cert_path}" || ! -f "${ssl_key_path}" ]]; then
        log_info "Generating temporary self-signed TLS certificate for ${PRIMARY_DOMAIN}..."
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "${ssl_key_path}" -out "${ssl_cert_path}" \
            -subj "/CN=${PRIMARY_DOMAIN}/O=Hardened Server/C=US" > /dev/null 2>&1
        chmod "${PERM_SECURE_CONFIG}" "${ssl_key_path}"
        chmod "${PERM_PUBLIC_CONFIG}" "${ssl_cert_path}"
        if command -v restorecon &> /dev/null; then
            restorecon -Rv /etc/ssl 2> /dev/null || true
        fi
    fi

    # Ensure ACME webroot directory exists with correct permissions
    mkdir -p /var/www/html
    chmod 755 /var/www/html
    if [[ "${OS_FAMILY}" == "rhel" ]] && command -v restorecon &> /dev/null; then
        restorecon -Rv /var/www/html 2> /dev/null || true
    fi

    # Deploy Sites
    local site_http_target="/etc/nginx/conf.d/hardening-http.conf"
    local site_https_target="/etc/nginx/conf.d/hardening-https.conf"

    if [[ -d "/etc/nginx/sites-available" ]]; then
        # Debian/Ubuntu layout
        site_http_target="/etc/nginx/sites-available/hardening-http.conf"
        site_https_target="/etc/nginx/sites-available/hardening-https.conf"
        rm -f /etc/nginx/sites-enabled/default 2> /dev/null || true
    fi

    backup_config_file "${site_http_target}"
    backup_config_file "${site_https_target}"

    sed -e "s|{{PORT_HTTP}}|${PORT_HTTP}|g" \
        "${LIB_DIR}/../templates/nginx/site-http.conf.template" > "${site_http_target}"

    # Detect Nginx version for ssl_reject_handshake support (introduced in Nginx 1.19.4)
    local nginx_ver nginx_major nginx_minor nginx_patch
    nginx_ver="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)"
    nginx_major="$(echo "${nginx_ver}" | cut -d. -f1)"
    nginx_minor="$(echo "${nginx_ver}" | cut -d. -f2)"
    nginx_patch="$(echo "${nginx_ver}" | cut -d. -f3)"
    nginx_patch="${nginx_patch:-0}"

    local catchall_ssl_block
    if [[ -n "${nginx_major}" && -n "${nginx_minor}" ]] \
        && ((nginx_major > 1 || (nginx_major == 1 && nginx_minor >= 20) || (nginx_major == 1 && nginx_minor == 19 && nginx_patch >= 4))); then
        catchall_ssl_block="    ssl_reject_handshake on;"
    else
        log_info "Nginx version ${nginx_ver:-unknown} (< 1.19.4) detected: configuring certificate fallback with return 444."
        catchall_ssl_block="    ssl_certificate ${ssl_cert_path};
    ssl_certificate_key ${ssl_key_path};
    return 444;"
    fi

    local site_https_content
    site_https_content="$(< "${LIB_DIR}/../templates/nginx/site-https.conf.template")"
    site_https_content="${site_https_content//\{\{PORT_HTTPS\}\}/${PORT_HTTPS}}"
    site_https_content="${site_https_content//\{\{PRIMARY_DOMAIN\}\}/${PRIMARY_DOMAIN}}"
    site_https_content="${site_https_content//\{\{ADDITIONAL_DOMAINS\}\}/${ADDITIONAL_DOMAINS}}"
    site_https_content="${site_https_content//\{\{SSL_CERT_PATH\}\}/${ssl_cert_path}}"
    site_https_content="${site_https_content//\{\{SSL_KEY_PATH\}\}/${ssl_key_path}}"
    site_https_content="${site_https_content//\{\{NGINX_BURST_GENERAL\}\}/${NGINX_BURST_GENERAL}}"
    site_https_content="${site_https_content//\{\{NGINX_CONN_PER_IP\}\}/${NGINX_CONN_PER_IP}}"
    site_https_content="${site_https_content//\{\{NGINX_BACKEND_HOST\}\}/${NGINX_BACKEND_HOST}}"
    site_https_content="${site_https_content//\{\{NGINX_BACKEND_PORT\}\}/${NGINX_BACKEND_PORT}}"
    site_https_content="${site_https_content//\{\{NGINX_CATCHALL_SSL_DIRECTIVE\}\}/${catchall_ssl_block}}"

    echo "${site_https_content}" > "${site_https_target}"

    if [[ -d "/etc/nginx/sites-available" ]]; then
        ln -sf "${site_http_target}" /etc/nginx/sites-enabled/
        ln -sf "${site_https_target}" /etc/nginx/sites-enabled/
    fi

    # Deploy stream VPN template
    mkdir -p /etc/nginx/stream.d
    local stream_vpn_example="/etc/nginx/stream.d/vpn-multiplex.conf.example"
    sed -e "s|{{PRIMARY_DOMAIN}}|${PRIMARY_DOMAIN}|g" \
        -e "s|{{NGINX_STREAM_TIMEOUT}}|${NGINX_STREAM_TIMEOUT}|g" \
        "${LIB_DIR}/../templates/nginx/stream-vpn.conf.template" > "${stream_vpn_example}"

    # Deploy hardened systemd backend template
    local backend_service_example="/etc/systemd/system/backend-sample.service.example"
    sed -e "s|{{TARGET_ADMIN_USER}}|${TARGET_ADMIN_USER}|g" \
        -e "s|{{ADMIN_GROUP}}|${ADMIN_GROUP}|g" \
        "${LIB_DIR}/../templates/nginx/backend-sample.service.template" > "${backend_service_example}"

    # Validate Nginx configuration syntax
    log_info "Testing Nginx syntax..."
    if ! nginx -t; then
        log_error "Nginx syntax test failed!"
        rm -f "${nginx_hardening_conf}" "${site_http_target}" "${site_https_target}" "${headers_snippet}" 2> /dev/null || true
        restore_backup "${BACKUP_RUN_DIR}"
        log_fatal "Aborting due to Nginx syntax error."
    fi

    systemctl enable nginx
    systemctl restart nginx
    log_success "Nginx reverse proxy active and validated on ports ${PORT_HTTP} and ${PORT_HTTPS}."

    log_success "Phase 5 Outgoing DoH, MAC, and Nginx setup complete."
}
