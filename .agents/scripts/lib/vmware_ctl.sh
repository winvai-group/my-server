#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/vmware_ctl.sh
# Purpose: Safe VMware Workstation (vmrun.exe) lifecycle helpers enforcing
#          golden-template protection (clone-* only) and strict 1-VM-at-a-time
#          RAM conservation.
# ==============================================================================
# shellcheck disable=SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_VMWARE_CTL_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_VMWARE_CTL_LOADED=1

_VMWARE_CTL_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${_VMWARE_CTL_LIB_DIR}/common.sh"

assert_clone_vm_name() {
    local vm_name="$1"
    if [[ ! "${vm_name}" =~ ^clone- ]]; then
        log_fatal "SAFETY GUARD: Refusing operation on non-clone VM '${vm_name}'. Golden templates must never be booted or modified."
    fi
}

build_vmx_win_path() {
    local vm_root_win="$1"
    local vm_name="$2"
    vm_root_win="${vm_root_win%\\}"
    printf '%s\\%s\\%s.vmx\n' "${vm_root_win}" "${vm_name}" "${vm_name}"
}

get_running_vm_count() {
    local vmrun_bin="$1"
    local out
    out="$(timeout 10s "${vmrun_bin}" list < /dev/null 2>&1 || true)"
    local count
    count="$(echo "${out}" | awk -F': ' '/Total running VMs:/ {print $2}' | tr -d '[:space:]\r')"
    if [[ -z "${count}" || ! "${count}" =~ ^[0-9]+$ ]]; then
        echo "-1"
        return 1
    fi
    echo "${count}"
}

assert_zero_running_vms() {
    local vmrun_bin="$1"
    local running
    running="$(get_running_vm_count "${vmrun_bin}")" || log_fatal "Failed to query running VMs via vmrun."
    if [[ "${running}" -ne 0 ]]; then
        log_fatal "RAM GUARD: ${running} VM(s) currently running. Stop all VMs before launching the next target."
    fi
}

vm_is_running() {
    local vmrun_bin="$1"
    local vmx_path="$2"
    local out
    out="$(timeout 10s "${vmrun_bin}" list < /dev/null 2>&1 | tr -d '\r' || true)"
    grep -Fqi "${vmx_path}" <<< "${out}"
}

vm_stop_clean() {
    local vmrun_bin="$1"
    local vm_name="$2"
    local vmx_path="$3"
    local stop_timeout="${4:-60}"

    assert_clone_vm_name "${vm_name}"
    if ! vm_is_running "${vmrun_bin}" "${vmx_path}"; then
        return 0
    fi

    log_info "Stopping VM '${vm_name}' gracefully (soft)..."
    local start_ts now_ts waited=0
    start_ts="$(date +%s)"
    if timeout "${stop_timeout}s" "${vmrun_bin}" stop "${vmx_path}" soft < /dev/null > /dev/null 2>&1; then
        while ((waited < stop_timeout)); do
            if ! vm_is_running "${vmrun_bin}" "${vmx_path}"; then
                log_success "VM '${vm_name}' powered off cleanly."
                return 0
            fi
            sleep 2
            now_ts="$(date +%s)"
            waited=$((now_ts - start_ts))
        done
    fi

    log_warn "Soft stop timed out for '${vm_name}'; issuing hard stop..."
    timeout 20s "${vmrun_bin}" stop "${vmx_path}" hard < /dev/null > /dev/null 2>&1 || true
    sleep 2
}

vm_has_snapshot() {
    local vmrun_bin="$1"
    local vmx_path="$2"
    local snap_name="$3"
    local snaps
    snaps="$(timeout 15s "${vmrun_bin}" listSnapshots "${vmx_path}" < /dev/null 2> /dev/null | tr -d '\r' || true)"
    grep -Fxq "${snap_name}" <<< "${snaps}"
}

vm_prepare_clean_clone() {
    local vmrun_bin="$1"
    local template_name="$2"
    local template_vmx="$3"
    local clone_name="$4"
    local clone_vmx="$5"
    local clean_mode="$6" # reclone | snapshot | existing
    local snapshot_name="${7:-clean-baseline}"

    assert_clone_vm_name "${clone_name}"

    if [[ "${template_name}" == "${clone_name}" ]]; then
        log_fatal "SAFETY GUARD: Source template and destination clone cannot be identical ('${clone_name}')."
    fi

    if [[ "${clean_mode}" == "reclone" ]]; then
        if vm_is_running "${vmrun_bin}" "${clone_vmx}"; then
            vm_stop_clean "${vmrun_bin}" "${clone_name}" "${clone_vmx}"
        fi
        local clone_vmx_unix=""
        if command -v wslpath > /dev/null 2>&1; then
            clone_vmx_unix="$(wslpath -u "${clone_vmx}" 2> /dev/null || true)"
        fi
        if [[ -z "${clone_vmx_unix}" || -e "${clone_vmx_unix}" ]]; then
            log_info "Deleting previous clone '${clone_name}' (if present)..."
            timeout 60s "${vmrun_bin}" deleteVM "${clone_vmx}" < /dev/null > /dev/null 2>&1 || true
            sleep 2
            if [[ -n "${clone_vmx_unix}" && -e "${clone_vmx_unix}" ]]; then
                log_warn "Retry deleting locked clone '${clone_name}'..."
                timeout 60s "${vmrun_bin}" deleteVM "${clone_vmx}" < /dev/null || true
                sleep 2
                if [[ -e "${clone_vmx_unix}" ]]; then
                    log_error "Failed to delete existing clone '${clone_name}' at '${clone_vmx}'. Ensure it is closed in VMware GUI."
                    return 1
                fi
            fi
        fi

        log_info "Creating fresh Full Clone '${clone_name}' from '${template_name}'..."
        if ! timeout 600s "${vmrun_bin}" clone "${template_vmx}" "${clone_vmx}" full -cloneName="${clone_name}" < /dev/null; then
            log_error "Full Clone failed for '${clone_name}' from '${template_name}'."
            return 1
        fi
        if ! vm_has_snapshot "${vmrun_bin}" "${clone_vmx}" "${snapshot_name}"; then
            log_info "Creating baseline snapshot '${snapshot_name}' on fresh clone '${clone_name}'..."
            timeout 120s "${vmrun_bin}" snapshot "${clone_vmx}" "${snapshot_name}" < /dev/null > /dev/null 2>&1 || true
        fi
        return 0
    fi

    if [[ "${clean_mode}" == "snapshot" ]]; then
        if vm_is_running "${vmrun_bin}" "${clone_vmx}"; then
            vm_stop_clean "${vmrun_bin}" "${clone_name}" "${clone_vmx}"
        fi
        if vm_has_snapshot "${vmrun_bin}" "${clone_vmx}" "${snapshot_name}"; then
            log_info "Reverting '${clone_name}' to snapshot '${snapshot_name}'..."
            if ! timeout 60s "${vmrun_bin}" revertToSnapshot "${clone_vmx}" "${snapshot_name}" < /dev/null; then
                log_error "Failed to revert '${clone_name}' to snapshot '${snapshot_name}'."
                return 1
            fi
        else
            log_error "SAFETY GUARD: Baseline snapshot '${snapshot_name}' is missing on '${clone_name}'. Refusing to snapshot current (potentially dirty) state (P1-12). Use --reclone from golden template instead."
            return 1
        fi
        return 0
    fi

    log_info "Using existing clone '${clone_name}' without reclone/revert (clean_mode=${clean_mode})."
}

vm_start_nogui() {
    local vmrun_bin="$1"
    local clone_name="$2"
    local clone_vmx="$3"

    assert_clone_vm_name "${clone_name}"
    assert_zero_running_vms "${vmrun_bin}"

    log_info "Starting VM '${clone_name}' (headless nogui)..."
    if ! timeout 60s "${vmrun_bin}" start "${clone_vmx}" nogui < /dev/null; then
        log_error "Failed to start VM '${clone_name}'."
        return 1
    fi
}

tcp_port_open() {
    local host="$1"
    local port="$2"
    python3 -c '
import socket
import sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3.0)
try:
    s.connect((host, port))
    banner = s.recv(16)
    sys.exit(0 if banner.startswith(b"SSH-") else 1)
except Exception:
    sys.exit(1)
finally:
    s.close()
' "${host}" "${port}" > /dev/null 2>&1
}

vm_resolve_reachable_ip() {
    local vmrun_bin="$1"
    local clone_vmx="$2"
    local host_only_ip="$3"
    local nat_ip="$4"
    local ssh_port="$5"
    local net_mode="${6:-auto}"

    local raw_candidates=()
    case "${net_mode}" in
        nat)
            [[ -n "${nat_ip}" ]] && raw_candidates+=("${nat_ip}")
            [[ -n "${host_only_ip}" ]] && raw_candidates+=("${host_only_ip}")
            ;;
        host_only)
            [[ -n "${host_only_ip}" ]] && raw_candidates+=("${host_only_ip}")
            [[ -n "${nat_ip}" ]] && raw_candidates+=("${nat_ip}")
            ;;
        *)
            [[ -n "${nat_ip}" ]] && raw_candidates+=("${nat_ip}")
            [[ -n "${host_only_ip}" ]] && raw_candidates+=("${host_only_ip}")
            ;;
    esac

    # Deduplicate candidate IPs (prevents double-probing the same host under UFW LIMIT 6/30s)
    local candidates=()
    local ip
    for ip in "${raw_candidates[@]}"; do
        if [[ " ${candidates[*]} " != *" ${ip} "* ]]; then
            candidates+=("${ip}")
        fi
    done

    for ip in "${candidates[@]}"; do
        if tcp_port_open "${ip}" "${ssh_port}"; then
            echo "${ip}"
            return 0
        fi
    done

    local guest_ip=""
    guest_ip="$(timeout 4s "${vmrun_bin}" getGuestIPAddress "${clone_vmx}" < /dev/null 2> /dev/null | tr -d '[:space:]\r' || true)"
    if [[ "${guest_ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ " ${candidates[*]} " != *" ${guest_ip} "* ]]; then
        if tcp_port_open "${guest_ip}" "${ssh_port}"; then
            echo "${guest_ip}"
            return 0
        fi
    fi
    return 1
}

vm_wait_ssh() {
    local vmrun_bin="$1"
    local clone_name="$2"
    local clone_vmx="$3"
    local host_only_ip="$4"
    local nat_ip="$5"
    local ssh_port="$6"
    local net_mode="$7"
    local timeout_sec="${8:-180}"

    log_info "Waiting up to ${timeout_sec}s for SSH on '${clone_name}' (port ${ssh_port})..." >&2
    local start_ts now_ts elapsed=0
    local next_report=30
    local active_ip=""
    start_ts="$(date +%s)"
    while ((elapsed < timeout_sec)); do
        if active_ip="$(vm_resolve_reachable_ip "${vmrun_bin}" "${clone_vmx}" "${host_only_ip}" "${nat_ip}" "${ssh_port}" "${net_mode}")"; then
            now_ts="$(date +%s)"
            elapsed=$((now_ts - start_ts))
            log_success "SSH ready on '${clone_name}' at ${active_ip}:${ssh_port} (${elapsed}s)." >&2
            echo "${active_ip}"
            return 0
        fi
        # Keep poll cadence strictly below UFW LIMIT (6 hits / 30s) so slow boots never self-lock out
        sleep 7
        now_ts="$(date +%s)"
        elapsed=$((now_ts - start_ts))
        if ((elapsed >= next_report && elapsed < timeout_sec)); then
            log_info "Still waiting for SSH on '${clone_name}' (${elapsed}s/${timeout_sec}s)..." >&2
            next_report=$((next_report + 30))
        fi
    done

    log_error "Timed out waiting for SSH on '${clone_name}' after ${elapsed}s (limit: ${timeout_sec}s)." >&2
    return 1
}
