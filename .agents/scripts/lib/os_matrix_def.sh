#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/os_matrix_def.sh
# Purpose: Canonical Ubuntu LTS (24.04 & 26.04) test matrix definitions, content
#          tree hashing, and dual-tier (docker_smoke + real_host_e2e) state verification.
# ==============================================================================
# shellcheck disable=SC2034,SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_OS_MATRIX_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_OS_MATRIX_LOADED=1

_OS_MATRIX_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${_OS_MATRIX_LIB_DIR}/common.sh"

# Canonical list of 2 required Ubuntu LTS test targets (1:1 parity across Docker & VMware)
readonly REQUIRED_OS_TARGETS=(
    "ubuntu-24.04"
    "ubuntu-26.04"
)

get_matrix_state_file() {
    local repo_root
    repo_root="$(get_repo_root)"
    echo "${repo_root}/.agents/knowledge/os-matrix-state.json"
}

compute_code_tree_hash() {
    local repo_root="${1:-}"
    local commit_sha="${2:-}"
    if [[ -z "${repo_root}" ]]; then
        repo_root="$(get_repo_root)"
    fi

    python3 - "${repo_root}" "${commit_sha}" << 'PYEOF'
import hashlib
import os
import subprocess
import sys

repo_root = os.path.abspath(sys.argv[1])
commit_sha = sys.argv[2].strip()

file_targets = [
    "deploy.sh",
    "setup.sh",
    "config/server.conf.example",
    "Makefile",
]
dir_targets = [
    "lib",
    "templates",
    ".github/workflows",
    ".agents/scripts",
    ".agents/hooks",
    "tests",
]

def in_scope(rel_path):
    rel_norm = rel_path.replace(os.sep, "/")
    if rel_norm in file_targets:
        return True
    for d in dir_targets:
        if rel_norm == d or rel_norm.startswith(d + "/"):
            return True
    return False

hasher = hashlib.sha256()

if commit_sha:
    # Hash strictly from committed Git tree objects (immune to dirty working tree)
    ls_res = subprocess.run(
        ["git", "-C", repo_root, "ls-tree", "-r", "-z", commit_sha],
        capture_output=True,
    )
    if ls_res.returncode != 0:
        sys.stderr.write(
            f"ERROR: git ls-tree failed for commit '{commit_sha}': "
            f"{ls_res.stderr.decode('utf-8', errors='replace').strip()}\n"
        )
        sys.exit(1)

    entries = []
    for raw_entry in ls_res.stdout.split(b"\0"):
        if not raw_entry:
            continue
        meta, path_bytes = raw_entry.split(b"\t", 1)
        rel = path_bytes.decode("utf-8", errors="surrogateescape")
        if in_scope(rel):
            parts = meta.decode("ascii").split()
            if len(parts) == 3 and parts[1] == "blob":
                entries.append((rel, parts[2]))

    if not entries:
        sys.stderr.write(f"ERROR: No tracked code-tree files found in commit '{commit_sha}'.\n")
        sys.exit(1)

    for rel, oid in sorted(entries, key=lambda x: x[0]):
        cat_res = subprocess.run(
            ["git", "-C", repo_root, "cat-file", "blob", oid],
            capture_output=True,
        )
        if cat_res.returncode != 0:
            sys.stderr.write(f"ERROR: git cat-file failed for {rel} ({oid}).\n")
            sys.exit(1)
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(cat_res.stdout)
        hasher.update(b"\0")
else:
    files = []
    for rel in file_targets:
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

    if not files:
        sys.stderr.write(f"ERROR: No code-tree files found in '{repo_root}'.\n")
        sys.exit(1)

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
    local source_tag="${6:-runner}"

    if [[ "${status}" != "PASS" && "${status}" != "FAIL" && "${status}" != "PENDING" ]]; then
        log_fatal "Invalid matrix status '${status}'. Expected PASS, FAIL, or PENDING."
    fi

    if [[ "${status}" == "PASS" && "${source_tag}" == "manual" ]]; then
        log_fatal "Self-attested manual PASS records are forbidden (P0-1). PASS must be attested by a verified runner."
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
    if [[ -n "${commit_sha}" && "${commit_sha}" != "working-tree" ]]; then
        if ! git -C "${repo_root}" cat-file -e "${commit_sha}^{commit}" > /dev/null 2>&1; then
            log_fatal "Cannot resolve commit '${commit_sha}' for code_tree_hash (fail-closed)."
        fi
        tree_hash="$(compute_code_tree_hash "${repo_root}" "${commit_sha}")"
    else
        tree_hash="$(compute_code_tree_hash "${repo_root}")"
    fi

    python3 - "${state_file}" "${target}" "${status}" "${commit_sha}" "${details}" "${tier_key}" "${tree_hash}" "${source_tag}" << 'PYEOF'
import datetime
import json
import sys

state_file, target, status, commit_sha, details, tier_key, tree_hash, source_tag = sys.argv[1:9]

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
tier_obj["commit_sha"] = commit_sha
tier_obj["code_tree_hash"] = tree_hash
tier_obj["attested_by"] = source_tag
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
    if [[ -n "${expected_commit}" && "${expected_commit}" != "working-tree" ]]; then
        if ! git -C "${repo_root}" cat-file -e "${expected_commit}^{commit}" > /dev/null 2>&1; then
            log_fatal "Cannot resolve expected commit '${expected_commit}' for gatekeeper verification (fail-closed)."
        fi
        current_tree_hash="$(compute_code_tree_hash "${repo_root}" "${expected_commit}")"
    else
        current_tree_hash="$(compute_code_tree_hash "${repo_root}")"
    fi

    python3 - "${state_file}" "${expected_commit}" "${current_tree_hash}" "${repo_root}" << 'PYEOF'
import json
import subprocess
import sys

state_file, expected_commit, current_tree_hash, repo_root = sys.argv[1:5]

CODE_TREE_PATHS = [
    "deploy.sh",
    "setup.sh",
    "config/server.conf.example",
    "Makefile",
    "lib",
    "templates",
    ".github/workflows",
    ".agents/scripts",
    ".agents/hooks",
    "tests",
]

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

required = [
    "ubuntu-24.04",
    "ubuntu-26.04",
]
allowed_attestors = {
    "docker-runner",
    "vmware-runner",
    "ci-runner",
}

def commit_matches_expected(recorded_sha):
    if not expected_commit or expected_commit == "working-tree":
        return True, ""
    if not recorded_sha:
        return False, "missing"
    if recorded_sha == expected_commit:
        return True, ""
    exists = subprocess.run(
        ["git", "-C", repo_root, "cat-file", "-e", f"{recorded_sha}^{{commit}}"],
        capture_output=True,
    )
    if exists.returncode != 0:
        return False, f"unknown:{recorded_sha}"
    anc = subprocess.run(
        ["git", "-C", repo_root, "merge-base", "--is-ancestor", recorded_sha, expected_commit],
        capture_output=True,
    )
    if anc.returncode != 0:
        return False, f"not-ancestor:{recorded_sha}"
    diff = subprocess.run(
        ["git", "-C", repo_root, "diff", "--quiet", recorded_sha, expected_commit, "--", *CODE_TREE_PATHS],
        capture_output=True,
    )
    if diff.returncode != 0:
        return False, f"tree-diff:{recorded_sha}"
    return True, ""

recorded_commit = data.get("commit_sha", "")
rec_ok, rec_reason = commit_matches_expected(recorded_commit)
commit_mismatch = not rec_ok

targets = data.get("targets", {})
docker_ok = []
docker_bad = []
real_ok = []
real_bad = []
stale_targets = []
unverified_targets = []
tier_commit_mismatches = []

def eval_tier(name, tier_name, info):
    status = info.get("status", "PENDING")
    tested = info.get("tested", False)
    t_hash = info.get("code_tree_hash", "")
    t_attested = info.get("attested_by", "")
    t_commit = info.get("commit_sha", "")

    if status != "PASS" or tested is not True:
        return False, f"{name}({status})"
    if t_attested not in allowed_attestors:
        unverified_targets.append(f"{name}:{tier_name}({t_attested or 'missing'})")
        return False, f"{name}(UNVERIFIED_ATTESTOR)"
    t_ok, t_reason = commit_matches_expected(t_commit)
    if not t_ok:
        tier_commit_mismatches.append(f"{name}:{tier_name}({t_reason})")
        return False, f"{name}(COMMIT_MISMATCH)"
    if t_hash != current_tree_hash:
        stale_targets.append(f"{name}:{tier_name}")
        return False, f"{name}(STALE_HASH)"
    return True, name

for name in required:
    info = targets.get(name, {})
    d_ok, d_label = eval_tier(name, "docker_smoke", info.get("docker_smoke", {}))
    if d_ok:
        docker_ok.append(d_label)
    else:
        docker_bad.append(d_label)

    r_ok, r_label = eval_tier(name, "real_host_e2e", info.get("real_host_e2e", {}))
    if r_ok:
        real_ok.append(r_label)
    else:
        real_bad.append(r_label)

hash_prefix_len = 16
print(f"CURRENT_CODE_TREE_HASH : {current_tree_hash[:hash_prefix_len]}...")
if expected_commit:
    print(f"EXPECTED_COMMIT        : {expected_commit}")
    print(f"RECORDED_COMMIT        : {recorded_commit or 'none'}")
print(f"DOCKER_SMOKE           : {len(docker_ok)}/{len(required)}")
print(f"REAL_HOST_E2E          : {len(real_ok)}/{len(required)}")
if commit_mismatch:
    print(f"COMMIT_SHA_MISMATCH    : expected '{expected_commit}', recorded '{recorded_commit or 'none'}' ({rec_reason})")
if tier_commit_mismatches:
    print("TIER_COMMIT_MISMATCH   : " + ", ".join(tier_commit_mismatches))
if docker_bad:
    print("DOCKER_PENDING_OR_FAIL : " + ", ".join(docker_bad))
if real_bad:
    print("REAL_PENDING_OR_FAIL   : " + ", ".join(real_bad))
if stale_targets:
    print("STALE_HASH_TARGETS     : " + ", ".join(stale_targets))
if unverified_targets:
    print("UNVERIFIED_ATTESTATION : " + ", ".join(unverified_targets))

if (
    not commit_mismatch
    and not tier_commit_mismatches
    and not unverified_targets
    and len(docker_ok) == len(required)
    and len(real_ok) == len(required)
):
    sys.exit(0)
sys.exit(1)
PYEOF
}
