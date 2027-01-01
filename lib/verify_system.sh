#!/bin/bash
# ==============================================================================
# linux-hardening-setup: lib/verify_system.sh
# Purpose: Kernel sysctl/apport, MAC, Nginx, auditd, backup, IAM/hostname,
#          and Lynis checks for the automated security verification suite.
# ==============================================================================

# Include guard
if [[ -n "${_LINUX_HARDENING_VERIFY_SYSTEM_LOADED:-}" ]]; then
    # shellcheck disable=SC2317
    return 0 2> /dev/null || exit 0
fi
readonly _LINUX_HARDENING_VERIFY_SYSTEM_LOADED=1

#######################################
# Audits a single sysctl parameter with container-aware WARN fallback.
# Arguments:
#   Display test name
#   Sysctl parameter key (e.g. fs.suid_dumpable)
#   Comparison operator ("eq" or "ge")
#   Expected integer value
#######################################
verify_sysctl_int_param() {
    local test_name="$1"
    local param_key="$2"
    local cmp_op="$3"
    local expected="$4"

    local actual
    actual="$(sysctl -n "${param_key}" 2> /dev/null || echo "")"

    local ok=false
    if [[ "${actual}" =~ ^[0-9]+$ ]]; then
        if [[ "${cmp_op}" == "ge" ]] && ((actual >= expected)); then
            ok=true
        elif [[ "${cmp_op}" == "eq" ]] && ((actual == expected)); then
            ok=true
        fi
    fi

    if [[ "${ok}" == "true" ]]; then
        report_result "${test_name}" "PASS" "${param_key} = ${actual}"
    elif is_container_env; then
        report_result "${test_name}" "WARN" "${param_key} is ${actual:-unavailable} (kernel tuning restricted in container)."
    else
        report_result "${test_name}" "FAIL" "${param_key} is ${actual:-unavailable}; expected ${cmp_op} ${expected}."
    fi
}

#######################################
# Check 5: Kernel Parameters (sysctl) & Apport Status
#######################################
verify_kernel_sysctl_section() {
    echo ""
    echo "--- 5. Kernel Hardening, Core Dumps & Performance ---"

    verify_sysctl_int_param "TCP SYN Cookies" "net.ipv4.tcp_syncookies" "eq" "${SYSCTL_ENABLE}"
    verify_sysctl_int_param "SUID Core Dump Restriction" "fs.suid_dumpable" "eq" "${SUID_DUMPABLE_DISABLE}"

    if command -v systemctl &> /dev/null; then
        local apport_enabled
        apport_enabled="$(systemctl is-enabled apport.service 2> /dev/null | head -n1 || true)"
        apport_enabled="${apport_enabled:-absent}"
        if systemctl is-active --quiet apport.service 2> /dev/null; then
            report_result "Apport Crash Reporter" "FAIL" "apport.service is active (risk of overriding fs.suid_dumpable)."
        elif [[ "${apport_enabled}" == "enabled" || "${apport_enabled}" == "enabled-runtime" ]]; then
            report_result "Apport Crash Reporter" "FAIL" "apport.service is enabled (${apport_enabled}); expected masked, disabled, or absent."
        else
            report_result "Apport Crash Reporter" "PASS" "apport.service is inactive and ${apport_enabled}."
        fi
    fi

    verify_sysctl_int_param "Kernel Pointer Restriction" "kernel.kptr_restrict" "eq" "${KPTR_RESTRICT_MAX}"
    verify_sysctl_int_param "Kernel Dmesg Restriction" "kernel.dmesg_restrict" "eq" "${DMESG_RESTRICT_ON}"
    verify_sysctl_int_param "Yama Ptrace Scope" "kernel.yama.ptrace_scope" "ge" "${PTRACE_SCOPE_RESTRICTED}"
    verify_sysctl_int_param "Unprivileged BPF Disabled" "kernel.unprivileged_bpf_disabled" "eq" "${BPF_DISABLE_UNPRIV}"
    verify_sysctl_int_param "Protected FIFOs" "fs.protected_fifos" "eq" "${PROTECTED_FIFOS_STRICT}"
    verify_sysctl_int_param "Protected Regular Files" "fs.protected_regular" "eq" "${PROTECTED_REGULAR_STRICT}"

    local val_bbr
    val_bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2> /dev/null || echo "unknown")"
    if [[ "${val_bbr}" == "bbr" ]]; then
        report_result "TCP Congestion Control (BBR)" "PASS" "net.ipv4.tcp_congestion_control = bbr"
    elif is_container_env; then
        report_result "TCP Congestion Control (BBR)" "WARN" "Active CC is ${val_bbr} (BBR kernel tuning restricted in container)."
    elif ! grep -qw 'bbr' /proc/sys/net/ipv4/tcp_available_congestion_control 2> /dev/null; then
        report_result "TCP Congestion Control (BBR)" "WARN" "Active CC is ${val_bbr} (tcp_bbr module unavailable in kernel)."
    else
        report_result "TCP Congestion Control (BBR)" "FAIL" "Active CC is ${val_bbr}; expected 'bbr'."
    fi
}

#######################################
# Check 6: Mandatory Access Control (MAC) & /dev/shm
#######################################
verify_mac_and_shm_section() {
    echo ""
    echo "--- 6. MAC & Filesystem Hardening ---"

    if command -v aa-status &> /dev/null && aa-status --enabled 2> /dev/null; then
        report_result "AppArmor Status" "PASS" "AppArmor is enabled and enforcing."
    elif is_container_env; then
        report_result "AppArmor Status" "WARN" "AppArmor unavailable or unprivileged in container environment."
    else
        report_result "AppArmor Status" "FAIL" "AppArmor is disabled."
    fi

    local shm_opts
    shm_opts="$(mount | grep -E '[[:space:]]/dev/shm[[:space:]]' || true)"
    if grep -q 'noexec' <<< "${shm_opts}" && grep -q 'nosuid' <<< "${shm_opts}" && grep -q 'nodev' <<< "${shm_opts}"; then
        report_result "/dev/shm Mount Security" "PASS" "/dev/shm mounted with nosuid,noexec,nodev."
    elif is_container_env; then
        report_result "/dev/shm Mount Security" "WARN" "/dev/shm lacks nosuid,noexec,nodev (container lacks remount privileges)."
    else
        report_result "/dev/shm Mount Security" "FAIL" "/dev/shm is NOT mounted with nosuid,noexec,nodev (${shm_opts:-unmounted})."
    fi
}

#######################################
# Check 7: Nginx Reverse Proxy & Defensive Mitigations
#######################################
verify_nginx_section() {
    local host_nginx_enabled="$1"

    echo ""
    echo "--- 7. Nginx Reverse Proxy & Defensive Security Mitigations ---"

    if [[ "${host_nginx_enabled}" == "false" ]]; then
        report_result "Nginx Syntax Validation" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); nginx -t skipped."
        if systemctl is-active --quiet nginx 2> /dev/null; then
            report_result "Nginx Service Status" "FAIL" "nginx.service is active despite ENABLE_HOST_NGINX=false."
        else
            report_result "Nginx Service Status" "PASS" "nginx.service disabled by configuration (ENABLE_HOST_NGINX=false)."
        fi
        report_result "Nginx Defensive Timeouts" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); defensive timeouts not enforced on host."
        report_result "Nginx Worker Capacity" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); worker_connections not enforced on host."
        report_result "Nginx Systemd Sandbox" "WARN" "Host Nginx disabled by configuration (ENABLE_HOST_NGINX=false); Nginx systemd sandbox not active."
        return 0
    fi

    if nginx -t &> /dev/null; then
        report_result "Nginx Syntax Validation" "PASS" "nginx -t passed with zero errors."
    else
        report_result "Nginx Syntax Validation" "FAIL" "nginx -t reported configuration errors."
    fi

    local nginx_deferred=false
    if systemctl is-active --quiet nginx 2> /dev/null; then
        report_result "Nginx Service Status" "PASS" "nginx.service is active (running)."
    elif get_external_tcp_port_owner "${PORT_HTTP}" &> /dev/null && get_external_tcp_port_owner "${PORT_HTTPS}" &> /dev/null; then
        nginx_deferred=true
        report_result "Nginx Service Status" "PASS" "nginx.service deferred (ports ${PORT_HTTP} and ${PORT_HTTPS} owned by external services)."
    else
        report_result "Nginx Service Status" "FAIL" "nginx.service is not running."
    fi

    local nginx_dump
    nginx_dump="$(nginx -T 2> /dev/null || true)"

    if grep -q 'client_body_timeout' <<< "${nginx_dump}" \
        && grep -q 'client_header_timeout' <<< "${nginx_dump}" \
        && grep -q 'send_timeout' <<< "${nginx_dump}" \
        && grep -q 'resolver_timeout' <<< "${nginx_dump}"; then
        report_result "Nginx Defensive Timeouts" "PASS" "client_body_timeout, client_header_timeout, send_timeout, and resolver_timeout enforced."
    elif [[ "${nginx_deferred}" == "true" ]]; then
        report_result "Nginx Defensive Timeouts" "WARN" "Nginx deferred to external web server; defensive timeouts not active on Nginx."
    else
        report_result "Nginx Defensive Timeouts" "FAIL" "Missing defensive Nginx timeout directives (client_body_timeout / resolver_timeout)."
    fi

    local active_wc
    active_wc="$(grep -E '^[[:space:]]*worker_connections' <<< "${nginx_dump}" | head -n1 | awk '{print $2}' | tr -d ';')"
    if [[ -n "${active_wc}" && "${active_wc}" =~ ^[0-9]+$ ]] && ((active_wc >= NGINX_WORKER_CONNECTIONS)); then
        report_result "Nginx Worker Capacity" "PASS" "worker_connections = ${active_wc} (>= ${NGINX_WORKER_CONNECTIONS})."
    elif [[ "${nginx_deferred}" == "true" ]]; then
        report_result "Nginx Worker Capacity" "WARN" "Nginx deferred to external web server (worker_connections=${active_wc:-unset})."
    else
        report_result "Nginx Worker Capacity" "FAIL" "worker_connections (${active_wc:-unset}) is below required threshold (${NGINX_WORKER_CONNECTIONS})."
    fi

    local sandbox_props=""
    sandbox_props="$(systemctl show nginx.service -p NoNewPrivileges -p ProtectSystem -p ProtectHome 2> /dev/null || true)"
    if grep -qE '^NoNewPrivileges=yes$' <<< "${sandbox_props}" \
        && grep -qE '^ProtectSystem=(full|strict|yes)$' <<< "${sandbox_props}" \
        && grep -qE '^ProtectHome=(yes|true|read-only|tmpfs)$' <<< "${sandbox_props}"; then
        report_result "Nginx Systemd Sandbox" "PASS" "NoNewPrivileges, ProtectSystem, and ProtectHome active."
    elif [[ "${nginx_deferred}" == "true" ]]; then
        report_result "Nginx Systemd Sandbox" "WARN" "Nginx deferred to external web server; Nginx systemd sandbox not enforced."
    else
        report_result "Nginx Systemd Sandbox" "FAIL" "Nginx systemd unit lacks required sandboxing (NoNewPrivileges/ProtectSystem/ProtectHome): ${sandbox_props:-unavailable}."
    fi
}

#######################################
# Check 9: Auditd Kernel Auditing Rules
#######################################
verify_auditd_section() {
    echo ""
    echo "--- 9. Audit Subsystem ---"

    if auditctl -l 2> /dev/null | grep -q 'identity'; then
        report_result "Auditd IAM Rules" "PASS" "auditd is actively monitoring identity files."
    elif is_container_env; then
        report_result "Auditd IAM Rules" "WARN" "auditctl -l unavailable or unprivileged in container (rules staged in /etc/audit/rules.d/)."
    else
        report_result "Auditd IAM Rules" "FAIL" "auditd IAM rules ('identity') are NOT loaded in kernel!"
    fi
}

#######################################
# Checks whether a Restic backup script contains a non-comment self-exclusion
# matching the configured local RESTIC_REPOSITORY (normalized without trailing
# slashes). Accepts either:
#   1. The rendered template pattern: RESTIC_REPO="<norm_repo>" (optional
#      trailing slash) plus exclude_args+=(--exclude "${normalized_repo}")
#      (or "${RESTIC_REPO}"), OR
#   2. An explicit --exclude "<norm_repo>" / --exclude '<norm_repo>' /
#      --exclude=<norm_repo> / --exclude <norm_repo> with proper token
#      boundaries (rejecting unrelated paths like /tmp or prefix collisions
#      like /var/lib/restic-repo-other).
# Arguments:
#   Script path
#   Configured RESTIC_REPOSITORY value
# Returns:
#   0 if matching self-exclusion is found, 1 otherwise
#######################################
restic_script_excludes_repo() {
    local script_path="$1"
    local repo_cfg="$2"

    local norm_repo="${repo_cfg}"
    while [[ "${norm_repo}" != "/" && "${norm_repo}" == */ ]]; do
        norm_repo="${norm_repo%/}"
    done

    local has_repo_var=false
    local has_tpl_exclude=false
    local line trimmed after_eq val candidate search before after lchar rchar

    while IFS= read -r line || [[ -n "${line}" ]]; do
        trimmed="${line#"${line%%[![:space:]]*}"}"
        [[ -z "${trimmed}" || "${trimmed}" == \#* ]] && continue

        # Match rendered template assignment: RESTIC_REPO="<norm_repo>"
        if [[ "${trimmed}" == RESTIC_REPO=* ]]; then
            after_eq="${trimmed#RESTIC_REPO=}"
            after_eq="${after_eq%"${after_eq##*[![:space:]]}"}"
            if [[ "${after_eq}" == \"*\" || "${after_eq}" == \'*\' ]]; then
                val="${after_eq:1:${#after_eq}-2}"
            else
                val="${after_eq}"
            fi
            while [[ "${val}" != "/" && "${val}" == */ ]]; do
                val="${val%/}"
            done
            if [[ "${val}" == "${norm_repo}" ]]; then
                has_repo_var=true
            else
                has_repo_var=false
            fi
        fi

        # Match rendered template exclusion array line
        # shellcheck disable=SC2016
        if [[ "${trimmed}" == *'exclude_args+=(--exclude "${normalized_repo}")'* ]] \
            || [[ "${trimmed}" == *'exclude_args+=(--exclude "${RESTIC_REPO}")'* ]]; then
            has_tpl_exclude=true
        fi

        # Match explicit --exclude targeting the normalized repository path
        for candidate in \
            "--exclude \"${norm_repo}\"" \
            "--exclude \"${norm_repo}/\"" \
            "--exclude '${norm_repo}'" \
            "--exclude '${norm_repo}/'" \
            "--exclude ${norm_repo}" \
            "--exclude ${norm_repo}/" \
            "--exclude=\"${norm_repo}\"" \
            "--exclude=\"${norm_repo}/\"" \
            "--exclude='${norm_repo}'" \
            "--exclude='${norm_repo}/'" \
            "--exclude=${norm_repo}" \
            "--exclude=${norm_repo}/"; do
            if [[ "${trimmed}" == *"${candidate}"* ]]; then
                search="${trimmed}"
                while [[ "${search}" == *"${candidate}"* ]]; do
                    before="${search%%"${candidate}"*}"
                    after="${search#*"${candidate}"}"
                    lchar="${before: -1}"
                    rchar="${after:0:1}"
                    if [[ (-z "${before}" || "${lchar}" == [[:space:]\(]) && (-z "${after}" || "${rchar}" == [[:space:]\)\;\&\|]) ]]; then
                        return 0
                    fi
                    search="${after}"
                done
            fi
        done
    done < "${script_path}"

    if [[ "${has_repo_var}" == "true" && "${has_tpl_exclude}" == "true" ]]; then
        return 0
    fi
    return 1
}

#######################################
# Check 10: Backup Manifest Integrity & Restic Readiness
#######################################
verify_backup_and_restic_section() {
    echo ""
    echo "--- 10. Backup Manifest & Rollback Readiness ---"

    local backup_base="${BACKUP_BASE_DIR:-${DEFAULT_BACKUP_BASE_DIR}}"
    local latest_backup
    latest_backup="$(find "${backup_base}" -maxdepth 1 -type d -name 'hardening-*' 2> /dev/null | sort -V | tail -n1 || true)"

    if [[ -n "${latest_backup}" && -s "${latest_backup}/manifest.log" ]]; then
        local file_count
        file_count="$(wc -l < "${latest_backup}/manifest.log")"
        report_result "Backup Snapshot" "PASS" "Snapshot ${latest_backup} contains ${file_count} tracked files."
    else
        report_result "Backup Snapshot" "FAIL" "No valid backup snapshot with non-empty manifest.log found in ${backup_base}."
    fi

    local restic_script="${RESTIC_BACKUP_SCRIPT:-/usr/local/bin/restic-backup.sh}"
    local restic_service="${RESTIC_BACKUP_SERVICE:-/etc/systemd/system/restic-backup.service}"
    if [[ -x "${restic_script}" ]]; then
        local restic_repo_cfg="${RESTIC_REPOSITORY:-${DEFAULT_RESTIC_REPOSITORY}}"
        if [[ "${restic_repo_cfg}" == /* ]]; then
            if restic_script_excludes_repo "${restic_script}" "${restic_repo_cfg}"; then
                report_result "Restic Self-Exclusion" "PASS" "Restic backup script contains self-exclusion guard matching local repository '${restic_repo_cfg}'."
            else
                report_result "Restic Self-Exclusion" "FAIL" "Local RESTIC_REPOSITORY '${restic_repo_cfg}' configured, but ${restic_script} is missing a matching '--exclude' guard for that path!"
            fi
        else
            report_result "Restic Self-Exclusion" "PASS" "RESTIC_REPOSITORY '${restic_repo_cfg}' is non-local; local self-exclusion guard is not required."
        fi
        if [[ -f "${restic_service}" ]]; then
            if grep -qE '^Environment=RESTIC_CACHE_DIR=' "${restic_service}"; then
                report_result "Restic Cache Dir Config" "PASS" "restic-backup.service sets explicit RESTIC_CACHE_DIR."
            else
                report_result "Restic Cache Dir Config" "FAIL" "restic-backup.service missing Environment=RESTIC_CACHE_DIR (risk under ProtectHome=read-only)."
            fi
        fi

        local restic_creds=false
        if [[ -s "/etc/restic/password" ]] \
            || [[ -n "${RESTIC_PASSWORD:-}" ]] \
            || { [[ -f "/etc/restic/restic.env" ]] && grep -Eq '^[[:space:]]*RESTIC_PASSWORD=.+' /etc/restic/restic.env; }; then
            restic_creds=true
        fi

        if [[ "${restic_creds}" == "true" ]]; then
            if systemctl is-active --quiet restic-backup.timer 2> /dev/null; then
                report_result "Restic Backup Readiness" "PASS" "Restic credentials configured and restic-backup.timer is active."
            else
                report_result "Restic Backup Readiness" "FAIL" "Restic credentials exist, but restic-backup.timer is inactive."
            fi
        else
            report_result "Restic Backup Readiness" "WARN" "Restic script deployed, but /etc/restic/password is not configured (timer deferred)."
        fi
    else
        report_result "Restic Backup Readiness" "FAIL" "Restic backup runner ${restic_script} is missing."
    fi
}

#######################################
# Check 11: IAM, Hostname & /etc/hosts Integrity
#######################################
verify_iam_and_hostname_section() {
    echo ""
    echo "--- 11. Identity, Access Management (IAM) & Hostname ---"

    if id "${TARGET_ADMIN_USER}" &> /dev/null; then
        report_result "Administrator Account" "PASS" "User '${TARGET_ADMIN_USER}' exists on system."
    else
        report_result "Administrator Account" "FAIL" "User '${TARGET_ADMIN_USER}' does not exist!"
    fi

    local sudoers_dropin="${SUDOERS_DROPIN_FILE:-/etc/sudoers.d/99-hardening-admin}"
    if [[ -f "${sudoers_dropin}" ]] && grep -q "${TARGET_ADMIN_USER}" "${sudoers_dropin}"; then
        if [[ "${ALLOW_PASSWORDLESS_SUDO:-false}" == "false" ]] && grep -q "NOPASSWD" "${sudoers_dropin}"; then
            report_result "Admin Sudo Privileges" "FAIL" "Sudoers drop-in grants NOPASSWD while ALLOW_PASSWORDLESS_SUDO=false."
        else
            report_result "Admin Sudo Privileges" "PASS" "Sudoers drop-in configured for '${TARGET_ADMIN_USER}' (ALLOW_PASSWORDLESS_SUDO=${ALLOW_PASSWORDLESS_SUDO:-false})."
        fi
    else
        report_result "Admin Sudo Privileges" "FAIL" "Sudoers drop-in missing or invalid for '${TARGET_ADMIN_USER}'."
    fi

    local admin_home
    admin_home="$(get_user_home "${TARGET_ADMIN_USER}" 2> /dev/null || echo "")"
    if [[ -n "${admin_home}" && -s "${admin_home}/.ssh/authorized_keys" ]] \
        && ssh-keygen -l -f "${admin_home}/.ssh/authorized_keys" &> /dev/null; then
        report_result "Admin SSH Authorized Keys" "PASS" "Valid public key(s) present in ${admin_home}/.ssh/authorized_keys."
    else
        report_result "Admin SSH Authorized Keys" "FAIL" "Missing, empty, or invalid SSH authorized_keys for '${TARGET_ADMIN_USER}'."
    fi

    local root_bashrc="${ROOT_BASHRC_FILE:-/root/.bashrc}"
    if [[ -f "${root_bashrc}" ]] && grep -Eq '^[[:space:]]*umask[[:space:]]+027\b' "${root_bashrc}"; then
        report_result "Root Environment Hardening" "PASS" "umask 027 enforced in ${root_bashrc}."
    else
        report_result "Root Environment Hardening" "FAIL" "umask 027 is NOT configured in ${root_bashrc}."
    fi

    local expected_hostname="${TARGET_HOSTNAME:-}"
    local actual_fqdn
    actual_fqdn="$(hostname -f 2> /dev/null || hostname 2> /dev/null || echo "")"
    if [[ -n "${expected_hostname}" && "${actual_fqdn}" == "${expected_hostname}" ]] \
        && ! [[ "${actual_fqdn}" =~ ([0-9]{1,3}\.){3}[0-9]{1,3} ]]; then
        report_result "System Hostname (FQDN)" "PASS" "hostname -f matches '${expected_hostname}' without concatenated IP tokens."
    else
        report_result "System Hostname (FQDN)" "FAIL" "hostname -f ('${actual_fqdn}') does not cleanly match TARGET_HOSTNAME ('${expected_hostname:-unset}')."
    fi

    local hosts_file="${HOSTS_FILE:-/etc/hosts}"
    local hosts_ok=true
    local hosts_reason=""
    if [[ -z "${expected_hostname}" ]]; then
        hosts_ok=false
        hosts_reason="TARGET_HOSTNAME is unset"
    elif [[ ! -r "${hosts_file}" ]]; then
        hosts_ok=false
        hosts_reason="${hosts_file} is missing or unreadable"
    elif grep -Ev '^[[:space:]]*#' "${hosts_file}" | grep -qE '[^[:space:]]127\.0\.1\.1([[:space:]]|$)'; then
        hosts_ok=false
        hosts_reason="Detected concatenated 127.0.1.1 entry in ${hosts_file}"
    else
        local mapping_line
        mapping_line="$(grep -E '^[[:space:]]*127\.0\.1\.1[[:space:]]+' "${hosts_file}" | head -n1 || true)"
        if [[ -z "${mapping_line}" ]]; then
            hosts_ok=false
            hosts_reason="Missing 127.0.1.1 entry in ${hosts_file}"
        elif ! awk -v host="${expected_hostname}" '{ found=0; for (i=2; i<=NF; i++) if ($i == host) found=1; exit (found ? 0 : 1) }' <<< "${mapping_line}"; then
            hosts_ok=false
            hosts_reason="127.0.1.1 entry '${mapping_line}' does not contain '${expected_hostname}'"
        else
            local extra_ips
            extra_ips="$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<< "${mapping_line}" | grep -vxF '127.0.1.1' || true)"
            if [[ -n "${extra_ips}" ]]; then
                hosts_ok=false
                hosts_reason="127.0.1.1 entry contains unexpected IP token(s): ${extra_ips}"
            fi
        fi
    fi

    if [[ "${hosts_ok}" == "true" ]]; then
        report_result "/etc/hosts Integrity" "PASS" "${hosts_file} contains clean 127.0.1.1 mapping for '${expected_hostname}'."
    else
        report_result "/etc/hosts Integrity" "FAIL" "${hosts_reason}."
    fi
}

#######################################
# Check 12: Lynis Compliance Audit (mktemp-safe)
#######################################
verify_lynis_section() {
    echo ""
    echo "--- 12. Lynis Security Audit ---"

    if command -v lynis &> /dev/null; then
        log_info "Executing Lynis quick compliance audit..."
        local lynis_log
        lynis_log="$(mktemp /tmp/lynis-quick.XXXXXX)"
        chmod "${PERM_SECURE_CONFIG}" "${lynis_log}"
        local lynis_score=""
        local lynis_rc=0
        timeout "${LYNIS_TIMEOUT_SEC}s" lynis audit system --quick --quiet > "${lynis_log}" 2>&1 || lynis_rc=$?
        if ((lynis_rc == 0)); then
            lynis_score="$(grep -E 'Hardening index' "${lynis_log}" 2> /dev/null | awk -F': ' '{print $2}' || echo 'Audit Completed')"
            rm -f "${lynis_log}"
            report_result "Lynis Security Audit" "PASS" "Lynis quick audit completed successfully (${lynis_score})."
        else
            rm -f "${lynis_log}"
            report_result "Lynis Security Audit" "WARN" "Lynis exited with code ${lynis_rc}."
        fi
    else
        report_result "Lynis Security Audit" "WARN" "Lynis package is not installed; skipping compliance audit."
    fi
}
