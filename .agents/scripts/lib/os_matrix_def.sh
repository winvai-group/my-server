#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/os_matrix_def.sh
# Purpose: Canonical 8-OS test matrix definitions, content tree hashing,
#          and dual-tier (docker_smoke + real_host_e2e) state verification.
# ==============================================================================

# Include guard
if [[ -n "${_AGENTS_LIB_OS_MATRIX_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_OS_MATRIX_LOADED=1

_OS_MATRIX_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${_OS_MATRIX_LIB_DIR}/common.sh"

# Canonical list of 8 required test targets (1:1 parity across Docker & VMware)
readonly REQUIRED_OS_TARGETS=(
    "ubuntu-24.04"
    "ubuntu-26.04"
    "debian-13"
    "almalinux-9"
    "almalinux-10.3"
    "centos-9-stream"
    "centos-10-stream"
    "fedora-45"
)

get_matrix_state_file() {
    local repo_root
    repo_root="$(get_repo_root)"
    echo "${repo_root}/.agents/knowledge/os-matrix-state.json"
}

compute_code_tree_hash() {
    local repo_root="${1:-}"
    if [[ -z "${repo_root}" ]]; then
        repo_root="$(get_repo_root)"
    fi

    python3 - "${repo_root}" << 'PYEOF'
import hashlib
import os
import sys

repo_root = os.path.abspath(sys.argv[1])
targets = [
    "deploy.sh",
    "setup.sh",
    "config/server.conf.example",
]
dir_targets = ["lib", "templates"]

files = []
for rel in targets:
    full = os.path.join(repo_root, rel)
    if os.path.isfile(full):
        files.append(rel)

for d in dir_targets:
    d_full = os.path.join(repo_root, d)
    if os.path.isdir(d_full):
        for root, _, filenames in os.walk(d_full):
            for fn in filenames:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, repo_root).replace(os.sep, "/")
                files.append(rel)

hasher = hashlib.sha256()
for rel in sorted(set(files)):
    full = os.path.join(repo_root, rel)
    hasher.update(rel.encode("utf-8"))
    hasher.update(b"\0")
    with open(full, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    hasher.update(b"\0")

print(hasher.hexdigest())
PYEOF
}

init_matrix_state_if_missing() {
    local state_file
    state_file="$(get_matrix_state_file)"
    local state_dir
    state_dir="$(dirname "${state_file}")"

    if [[ ! -d "${state_dir}" ]]; then
        mkdir -p "${state_dir}"
    fi

    if [[ ! -f "${state_file}" ]]; then
        local now_utc
        now_utc="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
        cat << EOF > "${state_file}"
{
  "last_updated": "${now_utc}",
  "commit_sha": "",
  "code_tree_hash": "",
  "targets": {
    "ubuntu-24.04": {
      "family": "debian",
      "notes": "Ubuntu 24.04 LTS (systemd socket activation, missing rsyslog)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "ubuntu-26.04": {
      "family": "debian",
      "notes": "Ubuntu 26.04 LTS",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "debian-13": {
      "family": "debian",
      "notes": "Debian 13.8 (Trixie - no bsdmainutils, systemd backend)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "almalinux-9": {
      "family": "rhel",
      "notes": "AlmaLinux 9.9 (RHEL 9 compatible, DNF4, SELinux)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "almalinux-10.3": {
      "family": "rhel",
      "notes": "AlmaLinux 10.3 (RHEL 10 baseline, DNF5, SELinux)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "centos-9-stream": {
      "family": "rhel",
      "notes": "CentOS Stream 9 (DNF4, SELinux)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "centos-10-stream": {
      "family": "rhel",
      "notes": "CentOS Stream 10 (DNF5, SELinux)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    },
    "fedora-45": {
      "family": "rhel",
      "notes": "Fedora 45 (DNF5, strict SELinux, firewalld)",
      "docker_smoke": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" },
      "real_host_e2e": { "tested": false, "status": "PENDING", "last_run": null, "code_tree_hash": "", "details": "" }
    }
  }
}
EOF
    fi
}

update_os_test_status() {
    local target="$1"
    local status="$2" # PASS or FAIL
    local commit_sha="$3"
    local details="${4:-}"
    local tier="${5:-real}" # docker or real

    if [[ "${status}" != "PASS" && "${status}" != "FAIL" && "${status}" != "PENDING" ]]; then
        log_fatal "Invalid matrix status '${status}'. Expected PASS, FAIL, or PENDING."
    fi

    local tier_key=""
    case "${tier}" in
        docker | docker_smoke) tier_key="docker_smoke" ;;
        real | real_host_e2e) tier_key="real_host_e2e" ;;
        *) log_fatal "Invalid verification tier '${tier}'. Expected 'docker' or 'real'." ;;
    esac

    init_matrix_state_if_missing
    local repo_root
    repo_root="$(get_repo_root)"
    local state_file
    state_file="$(get_matrix_state_file)"
    local tree_hash
    tree_hash="$(compute_code_tree_hash "${repo_root}")"

    python3 - "${state_file}" "${target}" "${status}" "${commit_sha}" "${details}" "${tier_key}" "${tree_hash}" << 'PYEOF'
import datetime
import json
import sys

state_file, target, status, commit_sha, details, tier_key, tree_hash = sys.argv[1:8]

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
data["commit_sha"] = commit_sha
data["code_tree_hash"] = tree_hash
data["last_updated"] = now_utc

targets = data.setdefault("targets", {})
if target not in targets:
    sys.stderr.write(f"Unknown OS target: {target}\n")
    sys.exit(1)

entry = targets[target]
tier_obj = entry.setdefault(tier_key, {})
tier_obj["tested"] = status == "PASS"
tier_obj["status"] = status
tier_obj["last_run"] = now_utc
tier_obj["code_tree_hash"] = tree_hash
if details:
    tier_obj["details"] = details

with open(state_file, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
}

verify_all_targets_passed() {
    local expected_commit="${1:-}"
    init_matrix_state_if_missing
    local repo_root
    repo_root="$(get_repo_root)"
    local state_file
    state_file="$(get_matrix_state_file)"
    local current_tree_hash
    current_tree_hash="$(compute_code_tree_hash "${repo_root}")"

    python3 - "${state_file}" "${expected_commit}" "${current_tree_hash}" << 'PYEOF'
import json
import sys

state_file, expected_commit, current_tree_hash = sys.argv[1:4]

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

required = [
    "ubuntu-24.04",
    "ubuntu-26.04",
    "debian-13",
    "almalinux-9",
    "almalinux-10.3",
    "centos-9-stream",
    "centos-10-stream",
    "fedora-45",
]

targets = data.get("targets", {})
docker_ok = []
docker_bad = []
real_ok = []
real_bad = []
stale_targets = []

for name in required:
    info = targets.get(name, {})
    d_info = info.get("docker_smoke", {})
    r_info = info.get("real_host_e2e", {})

    d_status = d_info.get("status", "PENDING")
    r_status = r_info.get("status", "PENDING")
    d_hash = d_info.get("code_tree_hash", "")
    r_hash = r_info.get("code_tree_hash", "")

    if d_status == "PASS" and d_hash == current_tree_hash:
        docker_ok.append(name)
    else:
        docker_bad.append(f"{name}({d_status})")
        if d_status == "PASS" and d_hash != current_tree_hash:
            stale_targets.append(f"{name}:docker_smoke")

    if r_status == "PASS" and r_hash == current_tree_hash:
        real_ok.append(name)
    else:
        real_bad.append(f"{name}({r_status})")
        if r_status == "PASS" and r_hash != current_tree_hash:
            stale_targets.append(f"{name}:real_host_e2e")

hash_prefix_len = 16
print(f"CURRENT_CODE_TREE_HASH : {current_tree_hash[:hash_prefix_len]}...")
print(f"DOCKER_SMOKE           : {len(docker_ok)}/{len(required)}")
print(f"REAL_HOST_E2E          : {len(real_ok)}/{len(required)}")
if docker_bad:
    print("DOCKER_PENDING_OR_FAIL : " + ", ".join(docker_bad))
if real_bad:
    print("REAL_PENDING_OR_FAIL   : " + ", ".join(real_bad))
if stale_targets:
    print("STALE_HASH_TARGETS     : " + ", ".join(stale_targets))

if len(docker_ok) == len(required) and len(real_ok) == len(required):
    sys.exit(0)
sys.exit(1)
PYEOF
}
