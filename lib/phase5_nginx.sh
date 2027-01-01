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
    local nginx_ver_override="${3:-}"
    local nginx_ver nginx_major nginx_minor nginx_patch

    if [[ -n "${nginx_ver_override}" ]]; then
        nginx_ver="${nginx_ver_override}"
    else
        nginx_ver="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)"
    fi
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
# Checks whether Nginx supports the standalone 'http2 on;' directive (>= 1.25.1).
# Arguments:
#   Optional Nginx version string override (for testing)
# Returns:
#   0 if standalone 'http2 on;' is supported, 1 otherwise
#######################################
nginx_supports_http2_directive() {
    local nginx_ver="${1:-}"
    if [[ -z "${nginx_ver}" ]]; then
        nginx_ver="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)"
    fi
    local nginx_major nginx_minor nginx_patch
    nginx_major="$(echo "${nginx_ver}" | cut -d. -f1)"
    nginx_minor="$(echo "${nginx_ver}" | cut -d. -f2)"
    nginx_patch="$(echo "${nginx_ver}" | cut -d. -f3)"
    nginx_patch="${nginx_patch:-0}"

    if [[ -n "${nginx_major}" && -n "${nginx_minor}" ]] \
        && ((nginx_major > 1 || (nginx_major == 1 && nginx_minor >= 26) || (nginx_major == 1 && nginx_minor == 25 && nginx_patch >= 1))); then
        return 0
    fi
    return 1
}

#######################################
# Renders Nginx HTTP and HTTPS site virtual host templates to target paths.
# Arguments:
#   HTTP site output path
#   HTTPS site output path
#   SSL certificate path
#   SSL private key path
#   Optional Nginx version override (for testing)
#######################################
render_nginx_site_configs() {
    local site_http_target="$1"
    local site_https_target="$2"
    local ssl_cert_path="$3"
    local ssl_key_path="$4"
    local nginx_ver_override="${5:-}"

    local site_http_content
    site_http_content="$(< "${LIB_DIR}/../templates/nginx/site-http.conf.template")"
    site_http_content="${site_http_content//\{\{PORT_HTTP\}\}/${PORT_HTTP}}"
    site_http_content="${site_http_content//\{\{PRIMARY_DOMAIN\}\}/${PRIMARY_DOMAIN}}"
    site_http_content="${site_http_content//\{\{ADDITIONAL_DOMAINS\}\}/${ADDITIONAL_DOMAINS}}"
    printf '%s\n' "${site_http_content}" > "${site_http_target}"

    local catchall_ssl_block
    catchall_ssl_block="$(build_nginx_catchall_ssl_block "${ssl_cert_path}" "${ssl_key_path}" "${nginx_ver_override}")"

    local http2_listen_opt=""
    local http2_directive=""
    if nginx_supports_http2_directive "${nginx_ver_override}"; then
        http2_directive="    http2 on;"
    else
        http2_listen_opt=" http2"
    fi

    local site_https_content
    site_https_content="$(< "${LIB_DIR}/../templates/nginx/site-https.conf.template")"
    site_https_content="${site_https_content//\{\{PORT_HTTPS\}\}/${PORT_HTTPS}}"
    site_https_content="${site_https_content//\{\{NGINX_HTTP2_LISTEN_OPT\}\}/${http2_listen_opt}}"
    site_https_content="${site_https_content//\{\{NGINX_HTTP2_DIRECTIVE\}\}/${http2_directive}}"
    site_https_content="${site_https_content//\{\{PRIMARY_DOMAIN\}\}/${PRIMARY_DOMAIN}}"
    site_https_content="${site_https_content//\{\{ADDITIONAL_DOMAINS\}\}/${ADDITIONAL_DOMAINS}}"
    site_https_content="${site_https_content//\{\{SSL_CERT_PATH\}\}/${ssl_cert_path}}"
    site_https_content="${site_https_content//\{\{SSL_KEY_PATH\}\}/${ssl_key_path}}"
    site_https_content="${site_https_content//\{\{NGINX_BURST_GENERAL\}\}/${NGINX_BURST_GENERAL}}"
    site_https_content="${site_https_content//\{\{NGINX_CONN_PER_IP\}\}/${NGINX_CONN_PER_IP}}"
    site_https_content="${site_https_content//\{\{NGINX_BACKEND_HOST\}\}/${NGINX_BACKEND_HOST}}"
    site_https_content="${site_https_content//\{\{NGINX_BACKEND_PORT\}\}/${NGINX_BACKEND_PORT}}"
    site_https_content="${site_https_content//\{\{NGINX_CATCHALL_SSL_DIRECTIVE\}\}/${catchall_ssl_block}}"

    printf '%s\n' "${site_https_content}" > "${site_https_target}"
}

#######################################
# Stops, disables, and clears failed state for host nginx.service.
# Arguments:
#   None
#######################################
disable_host_nginx_service() {
    systemctl stop nginx 2> /dev/null || true
    systemctl disable nginx 2> /dev/null || true
    systemctl reset-failed nginx 2> /dev/null || true
}

#######################################
# Renders and deploys the hardened Nginx reverse proxy configuration while
# preserving any existing non-Nginx services occupying HTTP or HTTPS ports.
# Globals:
#   OS_FAMILY, LIB_DIR, BACKUP_RUN_DIR, PRIMARY_DOMAIN, ADDITIONAL_DOMAINS
#   ENABLE_HOST_NGINX, DEFAULT_ENABLE_HOST_NGINX, NGINX_SITES_ENABLED_DIR
#   NGINX_WORKER_CONNECTIONS, NGINX_RATE_LIMIT_GENERAL_RATE, NGINX_HSTS_MAX_AGE
#   NGINX_CLIENT_BODY_TIMEOUT, NGINX_CLIENT_HEADER_TIMEOUT, NGINX_SEND_TIMEOUT
#   NGINX_RESOLVER_TIMEOUT, NGINX_STREAM_TIMEOUT, NGINX_BURST_GENERAL
#   NGINX_CONN_PER_IP, NGINX_BACKEND_HOST, NGINX_BACKEND_PORT
#   PORT_HTTP, PORT_HTTPS, TARGET_ADMIN_USER, ADMIN_GROUP
#   PERM_PUBLIC_CONFIG, PERM_SECURE_CONFIG
#######################################
# Build dynamic HSTS directive respecting NGINX_HSTS_INCLUDE_SUBDOMAINS / NGINX_HSTS_PRELOAD.
build_nginx_hsts_directive() {
    local max_age="${NGINX_HSTS_MAX_AGE}"
    local directive="max-age=${max_age}"
    if [[ "${NGINX_HSTS_INCLUDE_SUBDOMAINS:-${DEFAULT_NGINX_HSTS_INCLUDE_SUBDOMAINS}}" == "true" ]]; then
        directive="${directive}; includeSubDomains"
    fi
    if [[ "${NGINX_HSTS_PRELOAD:-${DEFAULT_NGINX_HSTS_PRELOAD}}" == "true" ]]; then
        directive="${directive}; preload"
    fi
    printf '%s' "${directive}"
}

render_security_headers_snippet() {
    local output_path="$1"
    local headers_template="${LIB_DIR}/../templates/nginx/security-headers.conf.template"
    local hsts_directive esc_hsts_directive
    hsts_directive="$(build_nginx_hsts_directive)"
    esc_hsts_directive="$(escape_sed_replacement "${hsts_directive}")"
    sed -e "s|{{NGINX_HSTS_DIRECTIVE}}|${esc_hsts_directive}|g" \
        -e "s|{{NGINX_HSTS_MAX_AGE}}|${NGINX_HSTS_MAX_AGE}|g" \
        "${headers_template}" > "${output_path}"
}

configure_nginx_reverse_proxy() {
    local host_nginx_enabled="${ENABLE_HOST_NGINX:-${DEFAULT_ENABLE_HOST_NGINX}}"
    if [[ "${host_nginx_enabled}" == "false" ]]; then
        log_info "Host Nginx reverse proxy is disabled by configuration (ENABLE_HOST_NGINX=false). Leaving ports ${PORT_HTTP}/${PORT_HTTPS} free for external or containerized proxies."
        local sites_enabled_dir="${NGINX_SITES_ENABLED_DIR:-/etc/nginx/sites-enabled}"
        rm -f "${sites_enabled_dir}/hardening-http.conf" "${sites_enabled_dir}/hardening-https.conf" 2> /dev/null || true
        disable_host_nginx_service
        return 0
    fi

    log_info "Configuring hardened Nginx reverse proxy..."

    # Clean default directives from main nginx.conf and tune worker connection capacity
    local main_nginx_conf="${NGINX_MAIN_CONF:-/etc/nginx/nginx.conf}"
    if [[ -f "${main_nginx_conf}" ]]; then
        backup_config_file "${main_nginx_conf}"
        sed -i -E 's/^[[:space:]]*server_tokens[[:space:]]+/#server_tokens /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*ssl_protocols[[:space:]]+/#ssl_protocols /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*ssl_prefer_server_ciphers[[:space:]]+/#ssl_prefer_server_ciphers /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*keepalive_timeout[[:space:]]+/#keepalive_timeout /' "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E "s/worker_connections[[:space:]]+[0-9]+;/worker_connections ${NGINX_WORKER_CONNECTIONS};/" "${main_nginx_conf}" 2> /dev/null || true
        sed -i -E 's/^[[:space:]]*#[[:space:]]*multi_accept[[:space:]]+on;/multi_accept on;/' "${main_nginx_conf}" 2> /dev/null || true
        # Safely comment out any default inline server block inside nginx.conf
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
    local nginx_conf_dir="${NGINX_CONF_DIR:-/etc/nginx/conf.d}"
    local nginx_hardening_conf="${nginx_conf_dir}/99-hardening.conf"
    mkdir -p "${nginx_conf_dir}"
    backup_config_file "${nginx_hardening_conf}"

    if [[ "${PRIMARY_DOMAIN}" == *"/"* || "${PRIMARY_DOMAIN}" == *$'\n'* || "${PRIMARY_DOMAIN}" == *" "* ]]; then
        log_fatal "Invalid PRIMARY_DOMAIN '${PRIMARY_DOMAIN}': must not contain '/', spaces, or newlines."
    fi

    local esc_rate esc_primary_domain esc_admin_user esc_admin_group
    esc_rate="$(escape_sed_replacement "${NGINX_RATE_LIMIT_GENERAL_RATE}")"
    esc_primary_domain="$(escape_sed_replacement "${PRIMARY_DOMAIN}")"
    esc_admin_user="$(escape_sed_replacement "${TARGET_ADMIN_USER}")"
    esc_admin_group="$(escape_sed_replacement "${ADMIN_GROUP}")"

    local nginx_template="${LIB_DIR}/../templates/nginx/99-hardening.conf.template"
    sed -e "s|{{NGINX_RATE_LIMIT_GENERAL_RATE}}|${esc_rate}|g" \
        -e "s|{{NGINX_CLIENT_BODY_TIMEOUT}}|${NGINX_CLIENT_BODY_TIMEOUT}|g" \
        -e "s|{{NGINX_CLIENT_HEADER_TIMEOUT}}|${NGINX_CLIENT_HEADER_TIMEOUT}|g" \
        -e "s|{{NGINX_SEND_TIMEOUT}}|${NGINX_SEND_TIMEOUT}|g" \
        -e "s|{{NGINX_RESOLVER_TIMEOUT}}|${NGINX_RESOLVER_TIMEOUT}|g" \
        "${nginx_template}" > "${nginx_hardening_conf}"
    chmod "${PERM_PUBLIC_CONFIG}" "${nginx_hardening_conf}"

    # Deploy Systemd Sandboxing Drop-in for Nginx Worker Isolation (Mitigates Worker RCE)
    local nginx_service_dir="${NGINX_SERVICE_DIR:-/etc/systemd/system/nginx.service.d}"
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

    # Deploy Security Headers Snippet (safe HSTS defaults without forced includeSubDomains/preload)
    local snippet_dir="${NGINX_SNIPPET_DIR:-/etc/nginx/snippets}"
    local headers_snippet="${snippet_dir}/security-headers.conf"
    mkdir -p "${snippet_dir}"
    backup_config_file "${headers_snippet}"

    render_security_headers_snippet "${headers_snippet}"
    chmod "${PERM_PUBLIC_CONFIG}" "${headers_snippet}"

    # Resolve site paths early so manual non-default certificates (e.g., Let's Encrypt)
    # are preserved BEFORE deciding whether to generate a default self-signed fallback.
    local sites_available_dir="${NGINX_SITES_AVAILABLE_DIR:-/etc/nginx/sites-available}"
    local sites_enabled_dir="${NGINX_SITES_ENABLED_DIR:-/etc/nginx/sites-enabled}"
    local site_http_target="${sites_available_dir}/hardening-http.conf"
    local site_https_target="${sites_available_dir}/hardening-https.conf"

    # TLS certificate path resolution (never overwrite custom configured paths)
    local ssl_cert_path="${SSL_CERT_PATH:-${DEFAULT_SSL_CERT_PATH}}"
    local ssl_key_path="${SSL_KEY_PATH:-${DEFAULT_SSL_KEY_PATH}}"
    local is_default_cert=false
    if [[ "${ssl_cert_path}" == "${DEFAULT_SSL_CERT_PATH}" && "${ssl_key_path}" == "${DEFAULT_SSL_KEY_PATH}" ]]; then
        is_default_cert=true
    fi

    # Preserve manually replaced non-default cert paths (e.g. Let's Encrypt) when using default config
    local preserved_manual_cert=false
    if [[ "${is_default_cert}" == "true" && -f "${site_https_target}" ]]; then
        local existing_cert existing_key
        existing_cert="$(awk '/^[[:space:]]*ssl_certificate[[:space:]]+/ { gsub(/;/, "", $2); print $2; exit }' "${site_https_target}" 2> /dev/null || true)"
        existing_key="$(awk '/^[[:space:]]*ssl_certificate_key[[:space:]]+/ { gsub(/;/, "", $2); print $2; exit }' "${site_https_target}" 2> /dev/null || true)"
        if [[ -n "${existing_cert}" && "${existing_cert}" != "${DEFAULT_SSL_CERT_PATH}" && -f "${existing_cert}" && -r "${existing_cert}" && -f "${existing_key}" && -r "${existing_key}" ]]; then
            log_warn "Preserving existing custom ssl_certificate '${existing_cert}' in ${site_https_target}."
            ssl_cert_path="${existing_cert}"
            ssl_key_path="${existing_key}"
            preserved_manual_cert=true
        fi
    fi

    if [[ "${preserved_manual_cert}" == "true" ]]; then
        log_info "Skipping default self-signed certificate generation due to preserved custom certificate."
    elif [[ "${is_default_cert}" == "true" ]]; then
        mkdir -p "$(dirname "${ssl_cert_path}")" "$(dirname "${ssl_key_path}")"
        if [[ ! -f "${ssl_cert_path}" || ! -f "${ssl_key_path}" ]]; then
            log_info "Generating temporary self-signed TLS certificate for ${PRIMARY_DOMAIN}..."
            openssl req -x509 -nodes -days "${SSL_SELFSIGNED_DAYS}" -newkey "${SSL_SELFSIGNED_KEYSPEC}" \
                -keyout "${ssl_key_path}" -out "${ssl_cert_path}" \
                -subj "/CN=${PRIMARY_DOMAIN}/O=Hardened Server/C=US" > /dev/null 2>&1
            chmod "${PERM_SECURE_CONFIG}" "${ssl_key_path}"
            chmod "${PERM_PUBLIC_CONFIG}" "${ssl_cert_path}"
        else
            log_info "Preserving existing self-signed TLS certificate at ${ssl_cert_path}."
        fi
    else
        # Custom cert/key configured: fail closed if missing or unreadable (never fall back to self-signed)
        if [[ ! -f "${ssl_cert_path}" || ! -r "${ssl_cert_path}" ]]; then
            log_fatal_code "${EXIT_ERR_CONFIG}" "Custom SSL_CERT_PATH '${ssl_cert_path}' is missing or unreadable. Refusing to generate self-signed fallback over a configured custom path."
        fi
        if [[ ! -f "${ssl_key_path}" || ! -r "${ssl_key_path}" ]]; then
            log_fatal_code "${EXIT_ERR_CONFIG}" "Custom SSL_KEY_PATH '${ssl_key_path}' is missing or unreadable. Refusing to generate self-signed fallback over a configured custom path."
        fi
        log_info "Using configured custom TLS certificate: ${ssl_cert_path}"
    fi

    # Opt-in ACME/Certbot note (never installs certbot by default)
    if [[ "${ENABLE_ACME_CERTBOT:-${DEFAULT_ENABLE_ACME_CERTBOT}}" == "true" ]]; then
        log_info "ENABLE_ACME_CERTBOT=true requested (ACME_EMAIL='${ACME_EMAIL:-}'). Ensure DNS points to this server before running certbot."
    fi

    # Ensure ACME webroot directory exists with correct permissions
    local webroot_dir="${NGINX_WEBROOT_DIR:-/var/www/html}"
    mkdir -p "${webroot_dir}"
    chmod "${PERM_WEBROOT_DIR}" "${webroot_dir}"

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

    # Deploy Sites (Ubuntu sites-available/sites-enabled layout; preserve disabled templates on conflict)
    mkdir -p "${sites_available_dir}" "${sites_enabled_dir}"
    rm -f "${sites_enabled_dir}/default" 2> /dev/null || true

    backup_config_file "${site_http_target}"
    backup_config_file "${site_https_target}"

    render_nginx_site_configs "${site_http_target}" "${site_https_target}" "${ssl_cert_path}" "${ssl_key_path}"

    if [[ "${enable_http_site}" == "true" ]]; then
        ln -sf "${site_http_target}" "${sites_enabled_dir}/"
    else
        rm -f "${sites_enabled_dir}/hardening-http.conf" 2> /dev/null || true
    fi
    if [[ "${enable_https_site}" == "true" ]]; then
        ln -sf "${site_https_target}" "${sites_enabled_dir}/"
    else
        rm -f "${sites_enabled_dir}/hardening-https.conf" 2> /dev/null || true
    fi

    # Deploy stream VPN template
    local stream_dir="${NGINX_STREAM_DIR:-/etc/nginx/stream.d}"
    mkdir -p "${stream_dir}"
    local stream_vpn_example="${stream_dir}/vpn-multiplex.conf.example"
    backup_config_file "${stream_vpn_example}"
    sed -e "s|{{PRIMARY_DOMAIN}}|${esc_primary_domain}|g" \
        -e "s|{{NGINX_STREAM_TIMEOUT}}|${NGINX_STREAM_TIMEOUT}|g" \
        "${LIB_DIR}/../templates/nginx/stream-vpn.conf.template" > "${stream_vpn_example}"

    # Deploy hardened systemd backend template
    local backend_service_example="${NGINX_BACKEND_EXAMPLE_PATH:-/etc/systemd/system/backend-sample.service.example}"
    mkdir -p "$(dirname "${backend_service_example}")"
    backup_config_file "${backend_service_example}"
    sed -e "s|{{TARGET_ADMIN_USER}}|${esc_admin_user}|g" \
        -e "s|{{ADMIN_GROUP}}|${esc_admin_group}|g" \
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
            if [[ -n "${BACKUP_RUN_DIR:-}" && -f "${BACKUP_RUN_DIR}/manifest.log" ]]; then
                log_warn "Triggering rollback from ${BACKUP_RUN_DIR} after nginx startup failure..."
                restore_backup "${BACKUP_RUN_DIR}"
            fi
            log_fatal "Aborting due to nginx.service startup failure."
        fi

        local active_ports=()
        [[ "${enable_http_site}" == "true" ]] && active_ports+=("${PORT_HTTP}")
        [[ "${enable_https_site}" == "true" ]] && active_ports+=("${PORT_HTTPS}")
        log_success "Nginx reverse proxy active and validated on port(s): ${active_ports[*]}."

        if systemctl is-active --quiet fail2ban 2> /dev/null; then
            systemctl restart fail2ban 2> /dev/null || true
        fi
    else
        log_warn "Both ports ${PORT_HTTP} and ${PORT_HTTPS} are occupied by external services. Deferring nginx.service startup."
        disable_host_nginx_service
    fi
}
