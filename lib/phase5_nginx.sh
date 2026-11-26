#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/phase5_nginx.sh
# Purpose: Nginx Reverse Proxy Hardening, Sandboxing, and Port-Conflict Handling.
# ==============================================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/constants.sh
source "${LIB_DIR}/constants.sh"
# shellcheck source=lib/common.sh
source "${LIB_DIR}/common.sh"

#######################################
# Builds the catch-all HTTPS server directive based on Nginx version support
# for ssl_reject_handshake (>= 1.19.4).
# Arguments:
#   Fallback self-signed certificate path
#   Fallback self-signed private key path
# Outputs:
#   Multi-line Nginx directive string
#######################################
build_nginx_catchall_ssl_block() {
    local ssl_cert_path="$1"
    local ssl_key_path="$2"
    local nginx_ver nginx_major nginx_minor nginx_patch

    nginx_ver="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)"
    nginx_major="$(echo "${nginx_ver}" | cut -d. -f1)"
    nginx_minor="$(echo "${nginx_ver}" | cut -d. -f2)"
    nginx_patch="$(echo "${nginx_ver}" | cut -d. -f3)"
    nginx_patch="${nginx_patch:-0}"

    if [[ -n "${nginx_major}" && -n "${nginx_minor}" ]] \
        && ((nginx_major > 1 || (nginx_major == 1 && nginx_minor >= 20) || (nginx_major == 1 && nginx_minor == 19 && nginx_patch >= 4))); then
        echo "    ssl_reject_handshake on;"
    else
        log_info "Nginx version ${nginx_ver:-unknown} (< 1.19.4) detected: configuring certificate fallback with return 444." >&2
        printf '    ssl_certificate %s;\n    ssl_certificate_key %s;\n    return 444;' "${ssl_cert_path}" "${ssl_key_path}"
    fi
}

#######################################
# Renders and deploys the hardened Nginx reverse proxy configuration while
# preserving any existing non-Nginx services occupying HTTP or HTTPS ports.
# Globals:
#   OS_FAMILY, LIB_DIR, BACKUP_RUN_DIR, PRIMARY_DOMAIN, ADDITIONAL_DOMAINS
#   NGINX_WORKER_CONNECTIONS, NGINX_RATE_LIMIT_GENERAL_RATE, NGINX_HSTS_MAX_AGE
#   NGINX_CLIENT_BODY_TIMEOUT, NGINX_CLIENT_HEADER_TIMEOUT, NGINX_SEND_TIMEOUT
#   NGINX_RESOLVER_TIMEOUT, NGINX_STREAM_TIMEOUT, NGINX_BURST_GENERAL
#   NGINX_CONN_PER_IP, NGINX_BACKEND_HOST, NGINX_BACKEND_PORT
#   PORT_HTTP, PORT_HTTPS, TARGET_ADMIN_USER, ADMIN_GROUP
#   PERM_PUBLIC_CONFIG, PERM_SECURE_CONFIG
#######################################
configure_nginx_reverse_proxy() {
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

    # Detect existing non-Nginx listeners on HTTP/HTTPS ports before enabling sites
    local http_conflict_owner=""
    local https_conflict_owner=""
    local enable_http_site=true
    local enable_https_site=true

    if http_conflict_owner="$(get_external_tcp_port_owner "${PORT_HTTP}")"; then
        enable_http_site=false
        log_warn "Port ${PORT_HTTP} is already occupied by an external service (${http_conflict_owner})."
        log_warn "Disabling Nginx HTTP listener on port ${PORT_HTTP} to preserve the existing service."
    fi

    if https_conflict_owner="$(get_external_tcp_port_owner "${PORT_HTTPS}")"; then
        enable_https_site=false
        log_warn "Port ${PORT_HTTPS} is already occupied by an external service (${https_conflict_owner})."
        log_warn "Disabling Nginx HTTPS listener on port ${PORT_HTTPS} to preserve the existing service."
    fi

    # Deploy Sites (preserving disabled templates on conflict)
    local site_http_target="/etc/nginx/conf.d/hardening-http.conf"
    local site_https_target="/etc/nginx/conf.d/hardening-https.conf"

    if [[ -d "/etc/nginx/sites-available" ]]; then
        # Debian/Ubuntu layout: always keep templates in sites-available, symlink only non-conflicting sites
        site_http_target="/etc/nginx/sites-available/hardening-http.conf"
        site_https_target="/etc/nginx/sites-available/hardening-https.conf"
        rm -f /etc/nginx/sites-enabled/default 2> /dev/null || true
    else
        # RHEL/CentOS/Fedora layout: conf.d/*.conf is auto-included; use .disabled on conflict
        if [[ "${enable_http_site}" == "true" ]]; then
            rm -f /etc/nginx/conf.d/hardening-http.conf.disabled 2> /dev/null || true
        else
            site_http_target="/etc/nginx/conf.d/hardening-http.conf.disabled"
            rm -f /etc/nginx/conf.d/hardening-http.conf 2> /dev/null || true
        fi
        if [[ "${enable_https_site}" == "true" ]]; then
            rm -f /etc/nginx/conf.d/hardening-https.conf.disabled 2> /dev/null || true
        else
            site_https_target="/etc/nginx/conf.d/hardening-https.conf.disabled"
            rm -f /etc/nginx/conf.d/hardening-https.conf 2> /dev/null || true
        fi
    fi

    backup_config_file "${site_http_target}"
    backup_config_file "${site_https_target}"

    sed -e "s|{{PORT_HTTP}}|${PORT_HTTP}|g" \
        "${LIB_DIR}/../templates/nginx/site-http.conf.template" > "${site_http_target}"

    local catchall_ssl_block
    catchall_ssl_block="$(build_nginx_catchall_ssl_block "${ssl_cert_path}" "${ssl_key_path}")"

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
        if [[ "${enable_http_site}" == "true" ]]; then
            ln -sf "${site_http_target}" /etc/nginx/sites-enabled/
        else
            rm -f /etc/nginx/sites-enabled/hardening-http.conf 2> /dev/null || true
        fi
        if [[ "${enable_https_site}" == "true" ]]; then
            ln -sf "${site_https_target}" /etc/nginx/sites-enabled/
        else
            rm -f /etc/nginx/sites-enabled/hardening-https.conf 2> /dev/null || true
        fi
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

    if [[ "${enable_http_site}" == "true" || "${enable_https_site}" == "true" ]]; then
        systemctl enable nginx
        if ! systemctl restart nginx; then
            log_error "nginx.service failed to start. Recent journal diagnostics:"
            journalctl -u nginx.service -n 20 --no-pager 2> /dev/null || true
            log_fatal "Aborting due to nginx.service startup failure."
        fi

        local active_ports=()
        [[ "${enable_http_site}" == "true" ]] && active_ports+=("${PORT_HTTP}")
        [[ "${enable_https_site}" == "true" ]] && active_ports+=("${PORT_HTTPS}")
        log_success "Nginx reverse proxy active and validated on port(s): ${active_ports[*]}."
    else
        log_warn "Both ports ${PORT_HTTP} and ${PORT_HTTPS} are occupied by external services. Deferring nginx.service startup."
        systemctl stop nginx 2> /dev/null || true
        systemctl disable nginx 2> /dev/null || true
        systemctl reset-failed nginx 2> /dev/null || true
    fi
}
