#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/os_matrix_def.sh
# Purpose: Canonical Ubuntu LTS (24.04 & 26.04) x 4-profile test matrix
#          definitions, secret-free manifest validation, content tree hashing,
#          and schema v2 dual-tier (docker_smoke + real_host_e2e) verification.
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

# Canonical list of 4 required deployment profiles per OS (2 x 4 = 8 runs)
readonly REQUIRED_MATRIX_PROFILES=(
    "standalone-web"
    "supabase-stack"
    "vpn-gateway"
    "vpn-nftables"
)

# Single source of truth for code_tree_hash and commit-diff gatekeeper scope
readonly MATRIX_CODE_TREE_FILES=(
    "deploy.sh"
    "setup.sh"
    "config/server.conf.example"
    "Makefile"
    ".agents/knowledge/matrix-profiles.json"
)

readonly MATRIX_CODE_TREE_DIRS=(
    "lib"
    "templates"
    ".github/workflows"
    ".github/actions"
    ".agents/scripts"
    ".agents/hooks"
    "tests"
)

get_matrix_state_file() {
    local repo_root
    repo_root="$(get_repo_root)"
    echo "${MATRIX_STATE_FILE:-${repo_root}/.agents/knowledge/os-matrix-state.json}"
}

# Pinned matrix-attestor GPG fingerprints (WP-10 key ceremony completed 2026-12-27).
# Both PRIMARY_FPR ($12) and SUBKEY_FPR ($3) are verified to strictly separate domains
# from the release-signing subkey sharing the same offline [C] root key.
readonly EXPECTED_MATRIX_ATTESTOR_PRIMARY_FPR="E6C8B455577EF998BF014A224C4451BC505A4BF3"
readonly EXPECTED_MATRIX_ATTESTOR_SUB_FPR="77FCFE3EA400D986FC185F0947565564760A4143"

verify_matrix_state_signature() {
    local state_file="${1:-}"
    if [[ -z "${state_file}" ]]; then
        state_file="$(get_matrix_state_file)"
    fi
    local sig_file="${2:-${MATRIX_ATTESTATION_SIG:-${state_file}.asc}}"
    local pubkey_file="${3:-${MATRIX_ATTESTOR_PUBKEY:-}}"
    local expected_primary="${4:-${EXPECTED_MATRIX_ATTESTOR_PRIMARY_FPR}}"
    local expected_subkey="${5:-${EXPECTED_MATRIX_ATTESTOR_SUB_FPR}}"
    local repo_root
    repo_root="$(get_repo_root)"

    if [[ -z "${expected_primary}" || -z "${expected_subkey}" ]]; then
        log_error "Matrix attestor GPG fingerprints are not pinned (complete WP-10 operator key ceremony first)."
        return 1
    fi
    if [[ ! -f "${state_file}" ]]; then
        log_error "Matrix state file missing: '${state_file}' (fail-closed)."
        return 1
    fi
    if [[ ! -f "${sig_file}" ]]; then
        log_error "Matrix attestation signature missing: '${sig_file}' (fail-closed)."
        return 1
    fi
    if ! command -v gpg > /dev/null 2>&1; then
        log_error "gpg is required to verify matrix attestation signature (fail-closed)."
        return 1
    fi

    local gnupghome
    gnupghome="$(mktemp -d -p "${RUNNER_TEMP:-/tmp}")"
    chmod 700 "${gnupghome}"

    local import_rc=0
    if [[ -n "${pubkey_file}" ]]; then
        if [[ ! -f "${pubkey_file}" ]]; then
            log_error "Matrix attestor public key file missing: '${pubkey_file}' (fail-closed)."
            rm -rf "${gnupghome}"
            return 1
        fi
        GNUPGHOME="${gnupghome}" gpg --batch --import "${pubkey_file}" > /dev/null 2>&1 || import_rc=$?
    else
        # Default strictly to origin/main (never trust PR HEAD working tree copy!)
        git -C "${repo_root}" show origin/main:.github/matrix-attestor-pubkey.asc 2> /dev/null \
            | GNUPGHOME="${gnupghome}" gpg --batch --import > /dev/null 2>&1 || import_rc=$?
    fi
    if [[ "${import_rc}" -ne 0 ]]; then
        log_error "Failed to import matrix-attestor public key (expected origin/main:.github/matrix-attestor-pubkey.asc)."
        rm -rf "${gnupghome}"
        return 1
    fi

    # Require strictly 1 primary [C] key and 1 [S] subkey matching pinned fingerprints
    local pub_fprs sub_fprs
    pub_fprs="$(GNUPGHOME="${gnupghome}" gpg --batch --with-colons --list-keys \
        | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')"
    sub_fprs="$(GNUPGHOME="${gnupghome}" gpg --batch --with-colons --list-keys \
        | awk -F: '$1 == "sub" { s = 1; next } s && $1 == "fpr" { print $10; s = 0 }')"
    if [[ "${pub_fprs}" != "${expected_primary}" ]]; then
        log_error "Matrix attestor pubkey primary FPR mismatch (expected solely '${expected_primary}', got '${pub_fprs:-empty}')."
        rm -rf "${gnupghome}"
        return 1
    fi
    if [[ "${sub_fprs}" != "${expected_subkey}" ]]; then
        log_error "Matrix attestor pubkey subkey FPR mismatch (expected solely '${expected_subkey}', got '${sub_fprs:-empty}')."
        rm -rf "${gnupghome}"
        return 1
    fi

    local raw_out=""
    local verify_rc=0
    raw_out="$(GNUPGHOME="${gnupghome}" gpg --batch --status-fd 1 --verify "${sig_file}" "${state_file}" 2>&1)" || verify_rc=$?
    rm -rf "${gnupghome}"

    if [[ "${verify_rc}" -ne 0 ]]; then
        log_error "Matrix state GPG signature verification failed (rc=${verify_rc})."
        return 1
    fi
    if grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG)\b' <<< "${raw_out}"; then
        log_error "Matrix state GPG verification reported invalid/expired/revoked signature status."
        return 1
    fi
    local validsig_count validsig_sub validsig_pri
    validsig_count="$(grep -cE '^\[GNUPG:\] VALIDSIG ' <<< "${raw_out}" || true)"
    if [[ "${validsig_count}" -ne 1 ]]; then
        log_error "Expected exactly 1 VALIDSIG line for matrix attestation, got ${validsig_count}."
        return 1
    fi
    validsig_sub="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 }' <<< "${raw_out}")"
    validsig_pri="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $12 }' <<< "${raw_out}")"
    if [[ "${validsig_sub}" != "${expected_subkey}" || "${validsig_pri}" != "${expected_primary}" ]]; then
        log_error "Matrix attestation domain-separation mismatch (subkey='${validsig_sub:-missing}', primary='${validsig_pri:-missing}')."
        return 1
    fi
    return 0
}

get_matrix_profiles_file() {
    local repo_root
    repo_root="$(get_repo_root)"
    echo "${MATRIX_PROFILES_MANIFEST:-${repo_root}/.agents/knowledge/matrix-profiles.json}"
}

validate_matrix_profiles_manifest() {
    local manifest_path="${1:-}"
    local repo_root
    repo_root="$(get_repo_root)"
    if [[ -z "${manifest_path}" ]]; then
        manifest_path="$(get_matrix_profiles_file)"
    fi
    local template_path="${repo_root}/config/server.conf.example"

    if [[ ! -f "${manifest_path}" ]]; then
        log_error "Matrix profiles manifest not found: '${manifest_path}' (fail-closed)."
        return 1
    fi
    if [[ ! -f "${template_path}" ]]; then
        log_error "Configuration template not found: '${template_path}' (fail-closed)."
        return 1
    fi

    python3 - "${manifest_path}" "${template_path}" << 'PYEOF'
import json
import re
import sys

manifest_path, template_path = sys.argv[1:3]

REQUIRED_PROFILES = [
    "standalone-web",
    "supabase-stack",
    "vpn-gateway",
    "vpn-nftables",
]

FORBIDDEN_KEYS = {
    "EXECUTION_MODE",
    "SERVER_IP",
    "SSH_PORT",
    "INITIAL_SSH_PORT",
    "SSH_USER",
    "INITIAL_USER",
    "INITIAL_AUTH_METHOD",
    "INITIAL_SSH_KEY_PATH",
    "INITIAL_PASSWORD",
    "INITIAL_PRIVILEGE_ESCALATION",
    "SUDO_PASSWORD",
    "SSH_EXTRA_OPTS",
    "TARGET_ADMIN_USER",
    "TARGET_ADMIN_PASSWORD_HASH",
    "TARGET_ADMIN_SSH_PUBKEY",
    "TARGET_ADMIN_SSH_PUBKEY_FILE",
    "TARGET_SSH_PORT",
    "TARGET_HOSTNAME",
    "PRIMARY_DOMAIN",
    "ADDITIONAL_DOMAINS",
    "RESTIC_REPOSITORY",
}

ENUM_RULES = {
    "ALLOW_PASSWORDLESS_SUDO": {"true", "false"},
    "ENABLE_HOST_NGINX": {"true", "false"},
    "ENABLE_IP_FORWARDING": {"true", "false"},
    "PROTECT_UFW_APT_PIN": {"true", "false"},
    "SSH_ALLOW_TCP_FORWARDING": {"no", "local", "yes"},
    "RP_FILTER_MODE": {"strict", "loose", "auto"},
    "FAIL2BAN_BANACTION": {"ufw", "nftables-multiport", "iptables-multiport"},
    "FAIL2BAN_ENABLE_NGINX_JAILS": {"auto", "true", "false"},
}

def load_template_keys(path):
    keys = set()
    pat = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=.*$")
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = pat.match(line)
            if m:
                keys.add(m.group(1))
    return keys

try:
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception as exc:
    sys.stderr.write(f"ERROR: Invalid JSON in matrix profiles manifest '{manifest_path}': {exc}\n")
    sys.exit(1)

if not isinstance(data, dict):
    sys.stderr.write("ERROR: Matrix profiles manifest must be a JSON object.\n")
    sys.exit(1)

if data.get("schema_version") != 1:
    sys.stderr.write(f"ERROR: Unsupported manifest schema_version: {data.get('schema_version')!r} (expected 1).\n")
    sys.exit(1)

req = data.get("required_profiles")
if not isinstance(req, list) or not req:
    sys.stderr.write("ERROR: Manifest 'required_profiles' must be a non-empty list.\n")
    sys.exit(1)

if len(req) != len(set(req)) or set(req) != set(REQUIRED_PROFILES):
    sys.stderr.write(
        f"ERROR: Manifest 'required_profiles' must exactly match canonical set {REQUIRED_PROFILES} "
        f"(got {req}).\n"
    )
    sys.exit(1)

profiles = data.get("profiles")
if not isinstance(profiles, dict):
    sys.stderr.write("ERROR: Manifest 'profiles' must be a JSON object.\n")
    sys.exit(1)

for pid in REQUIRED_PROFILES:
    if pid not in profiles:
        sys.stderr.write(f"ERROR: Missing required profile definition '{pid}' in manifest.\n")
        sys.exit(1)

known_keys = load_template_keys(template_path)
if not known_keys:
    sys.stderr.write(f"ERROR: No template keys parsed from '{template_path}'.\n")
    sys.exit(1)

for pid, p_obj in profiles.items():
    if not isinstance(pid, str) or not re.match(r"^[a-z0-9-]+$", pid):
        sys.stderr.write(f"ERROR: Invalid profile ID '{pid}'. Allowed: [a-z0-9-].\n")
        sys.exit(1)
    if not isinstance(p_obj, dict):
        sys.stderr.write(f"ERROR: Profile '{pid}' must be a JSON object.\n")
        sys.exit(1)
    overrides = p_obj.get("overrides")
    if not isinstance(overrides, dict):
        sys.stderr.write(f"ERROR: Profile '{pid}' must contain an 'overrides' object.\n")
        sys.exit(1)
    for k, v in overrides.items():
        if k in FORBIDDEN_KEYS:
            sys.stderr.write(f"ERROR: Forbidden secret/environment key '{k}' in profile '{pid}'.\n")
            sys.exit(1)
        if k not in known_keys:
            sys.stderr.write(f"ERROR: Unknown configuration key '{k}' in profile '{pid}' (not in server.conf.example).\n")
            sys.exit(1)
        if not isinstance(v, str):
            sys.stderr.write(f"ERROR: Override value for '{k}' in profile '{pid}' must be a string (got {type(v).__name__}).\n")
            sys.exit(1)
        if any(ch in v for ch in ("\n", "\r", "\0")):
            sys.stderr.write(f"ERROR: Control character/newline in value for '{k}' in profile '{pid}'.\n")
            sys.exit(1)
        if k in ENUM_RULES and v not in ENUM_RULES[k]:
            allowed = ", ".join(sorted(ENUM_RULES[k]))
            sys.stderr.write(f"ERROR: Invalid value '{v}' for '{k}' in profile '{pid}' (allowed: {allowed}).\n")
            sys.exit(1)

sys.exit(0)
PYEOF
}

resolve_matrix_profiles() {
    local manifest_path="$1"
    local choice="${2:-all}"

    validate_matrix_profiles_manifest "${manifest_path}" || return 1

    python3 - "${manifest_path}" "${choice}" << 'PYEOF'
import json
import sys

manifest_path, choice = sys.argv[1:3]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)

req = data["required_profiles"]
profiles = data["profiles"]

if choice == "all":
    selected = req
else:
    raw = [x.strip() for x in choice.split(",") if x.strip()]
    if not raw:
        sys.stderr.write("ERROR: Empty profile selection.\n")
        sys.exit(1)
    seen = set()
    selected = []
    for pid in raw:
        if pid not in profiles:
            sys.stderr.write(f"ERROR: Unknown profile '{pid}' (available: {', '.join(profiles.keys())}).\n")
            sys.exit(1)
        if pid not in seen:
            seen.add(pid)
            selected.append(pid)

for pid in selected:
    print(pid)
PYEOF
}

get_matrix_profile_overrides_json() {
    local manifest_path="$1"
    local profile_id="$2"

    validate_matrix_profiles_manifest "${manifest_path}" || return 1

    python3 - "${manifest_path}" "${profile_id}" << 'PYEOF'
import json
import sys

manifest_path, profile_id = sys.argv[1:3]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)

p = data.get("profiles", {}).get(profile_id)
if p is None:
    sys.stderr.write(f"ERROR: Profile '{profile_id}' not found in '{manifest_path}'.\n")
    sys.exit(1)

print(json.dumps(p.get("overrides", {})))
PYEOF
}

compute_code_tree_hash() {
    local repo_root="${1:-}"
    local commit_sha="${2:-}"
    if [[ -z "${repo_root}" ]]; then
        repo_root="$(get_repo_root)"
    fi

    local files_csv dirs_csv
    files_csv="$(
        IFS=,
        echo "${MATRIX_CODE_TREE_FILES[*]}"
    )"
    dirs_csv="$(
        IFS=,
        echo "${MATRIX_CODE_TREE_DIRS[*]}"
    )"

    # Keep env prefix on a single line so kcov properly skips the Python heredoc body
    MATRIX_CODE_TREE_FILES_CSV="${files_csv}" MATRIX_CODE_TREE_DIRS_CSV="${dirs_csv}" python3 - "${repo_root}" "${commit_sha}" << 'PYEOF'
import hashlib
import os
import shutil
import subprocess
import sys

GIT_BIN = shutil.which("git") or "/usr/bin/git"

repo_root = os.path.abspath(sys.argv[1])
commit_sha = sys.argv[2].strip()

file_targets = [p for p in os.environ["MATRIX_CODE_TREE_FILES_CSV"].split(",") if p]
dir_targets = [p for p in os.environ["MATRIX_CODE_TREE_DIRS_CSV"].split(",") if p]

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
    ls_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_root, "ls-tree", "-r", "-z", commit_sha],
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
        cat_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
            [GIT_BIN, "-C", repo_root, "cat-file", "blob", oid],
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
  "schema_version": 2,
  "last_updated": "${now_utc}",
  "commit_sha": "",
  "code_tree_hash": "",
  "targets": {
    "ubuntu-24.04": {
      "family": "debian",
      "notes": "Ubuntu 24.04 LTS (systemd socket activation, missing rsyslog)",
      "docker_smoke": { "tested": false, "status": "PENDING", "code_tree_hash": "", "commit_sha": "", "attested_by": "", "profiles": {} },
      "real_host_e2e": { "tested": false, "status": "PENDING", "code_tree_hash": "", "commit_sha": "", "attested_by": "", "profiles": {} }
    },
    "ubuntu-26.04": {
      "family": "debian",
      "notes": "Ubuntu 26.04 LTS",
      "docker_smoke": { "tested": false, "status": "PENDING", "code_tree_hash": "", "commit_sha": "", "attested_by": "", "profiles": {} },
      "real_host_e2e": { "tested": false, "status": "PENDING", "code_tree_hash": "", "commit_sha": "", "attested_by": "", "profiles": {} }
    }
  }
}
EOF
    fi
}

update_os_profile_status() {
    local target="$1"
    local profile_id="$2"
    local status="$3" # PASS, FAIL, or PENDING
    local commit_sha="$4"
    local details="${5:-}"
    local tier="${6:-real}" # docker or real
    local source_tag="${7:-runner}"
    local verify_reboot="${8:-false}"
    local verify_live="${9:-false}"
    local manifest_path="${10:-}"

    if [[ "${status}" != "PASS" && "${status}" != "FAIL" && "${status}" != "PENDING" ]]; then
        log_fatal "Invalid matrix status '${status}'. Expected PASS, FAIL, or PENDING."
    fi
    if [[ "${status}" == "PASS" && "${source_tag}" == "manual" ]]; then
        log_fatal "Self-attested manual PASS records are forbidden (P0-1). PASS must be attested by a verified runner."
    fi
    if [[ "${verify_reboot}" != "true" && "${verify_reboot}" != "false" ]]; then
        log_fatal "Invalid verify_reboot flag '${verify_reboot}' (expected 'true' or 'false')."
    fi
    if [[ "${verify_live}" != "true" && "${verify_live}" != "false" ]]; then
        log_fatal "Invalid verify_live flag '${verify_live}' (expected 'true' or 'false')."
    fi

    local tier_key=""
    case "${tier}" in
        docker | docker_smoke) tier_key="docker_smoke" ;;
        real | real_host_e2e) tier_key="real_host_e2e" ;;
        *) log_fatal "Invalid verification tier '${tier}'. Expected 'docker' or 'real'." ;;
    esac

    if [[ -z "${manifest_path}" ]]; then
        manifest_path="$(get_matrix_profiles_file)"
    fi
    validate_matrix_profiles_manifest "${manifest_path}" || log_fatal "Manifest validation failed (fail-closed)."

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

    python3 - "${state_file}" "${manifest_path}" "${target}" "${profile_id}" "${status}" "${commit_sha}" "${details}" "${tier_key}" "${tree_hash}" "${source_tag}" "${verify_reboot}" "${verify_live}" << 'PYEOF'
import datetime
import json
import sys

(
    state_file,
    manifest_path,
    target,
    profile_id,
    status,
    commit_sha,
    details,
    tier_key,
    tree_hash,
    source_tag,
    verify_reboot_str,
    verify_live_str,
) = sys.argv[1:]

verify_reboot = verify_reboot_str == "true"
verify_live = verify_live_str == "true"
allowed_attestors = {"docker-runner", "vmware-runner", "ci-runner"}

with open(manifest_path, "r", encoding="utf-8") as f:
    manifest = json.load(f)
required_profiles = manifest["required_profiles"]
if profile_id not in manifest["profiles"]:
    sys.stderr.write(f"ERROR: Unknown profile '{profile_id}' in manifest.\n")
    sys.exit(1)

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
data["schema_version"] = 2
data["commit_sha"] = commit_sha
data["code_tree_hash"] = tree_hash
data["last_updated"] = now_utc

targets = data.setdefault("targets", {})
if target not in targets:
    sys.stderr.write(f"Unknown OS target: {target}\n")
    sys.exit(1)

entry = targets[target]
tier_obj = entry.setdefault(tier_key, {})
profiles_map = tier_obj.get("profiles")
if not isinstance(profiles_map, dict):
    profiles_map = {}
tier_obj["profiles"] = profiles_map

rec = {
    "tested": status == "PASS",
    "status": status,
    "last_run": now_utc,
    "commit_sha": commit_sha,
    "code_tree_hash": tree_hash,
    "attested_by": source_tag,
    "details": details,
}
if tier_key == "real_host_e2e":
    rec["verify_reboot"] = verify_reboot
    rec["verify_live"] = verify_live
profiles_map[profile_id] = rec

# Recompute aggregate tier strictly from all required profiles (fail-closed)
all_pass = True
any_fail = False
for pid in required_profiles:
    p_rec = profiles_map.get(pid, {})
    p_status = p_rec.get("status", "PENDING")
    if p_status == "FAIL":
        any_fail = True
    if (
        p_status != "PASS"
        or p_rec.get("tested") is not True
        or p_rec.get("attested_by") not in allowed_attestors
        or p_rec.get("code_tree_hash") != tree_hash
        or (
            tier_key == "real_host_e2e"
            and (p_rec.get("verify_reboot") is not True or p_rec.get("verify_live") is not True)
        )
    ):
        all_pass = False

tier_obj["tested"] = all_pass
tier_obj["status"] = "PASS" if all_pass else ("FAIL" if any_fail else "PENDING")
tier_obj["last_run"] = now_utc
tier_obj["commit_sha"] = commit_sha
tier_obj["code_tree_hash"] = tree_hash
tier_obj["attested_by"] = source_tag

with open(state_file, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
}

update_os_test_status() {
    local target="$1"
    local status="$2" # PASS or FAIL
    local commit_sha="$3"
    local details="${4:-}"
    local tier="${5:-real}" # docker or real
    local source_tag="${6:-runner}"

    if [[ "${status}" == "PASS" && "${source_tag}" == "manual" ]]; then
        log_fatal "Self-attested manual PASS records are forbidden (P0-1). PASS must be attested by a verified runner."
    fi
    log_fatal "Aggregate update_os_test_status is disabled under schema v2. Use update_os_profile_status <target> <profile_id> ... instead."
}

verify_all_targets_passed() {
    local expected_commit="${1:-}"
    local manifest_path="${2:-}"
    if [[ -z "${manifest_path}" ]]; then
        manifest_path="$(get_matrix_profiles_file)"
    fi
    if ! validate_matrix_profiles_manifest "${manifest_path}"; then
        return 1
    fi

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

    local files_csv dirs_csv
    files_csv="$(
        IFS=,
        echo "${MATRIX_CODE_TREE_FILES[*]}"
    )"
    dirs_csv="$(
        IFS=,
        echo "${MATRIX_CODE_TREE_DIRS[*]}"
    )"

    # Keep env prefix on a single line so kcov properly skips the Python heredoc body
    MATRIX_CODE_TREE_FILES_CSV="${files_csv}" MATRIX_CODE_TREE_DIRS_CSV="${dirs_csv}" python3 - "${state_file}" "${manifest_path}" "${expected_commit}" "${current_tree_hash}" "${repo_root}" << 'PYEOF'
import json
import os
import shutil
import subprocess
import sys

GIT_BIN = shutil.which("git") or "/usr/bin/git"

state_file, manifest_path, expected_commit, current_tree_hash, repo_root = sys.argv[1:6]

CODE_TREE_PATHS = [
    p for p in (
        os.environ["MATRIX_CODE_TREE_FILES_CSV"].split(",")
        + os.environ["MATRIX_CODE_TREE_DIRS_CSV"].split(",")
    ) if p
]

with open(manifest_path, "r", encoding="utf-8") as f:
    manifest = json.load(f)
required_profiles = manifest["required_profiles"]

with open(state_file, "r", encoding="utf-8") as f:
    data = json.load(f)

required_os = [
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
    exists = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_root, "cat-file", "-e", f"{recorded_sha}^{{commit}}"],
        capture_output=True,
    )
    if exists.returncode != 0:
        return False, f"unknown:{recorded_sha}"
    anc = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_root, "merge-base", "--is-ancestor", recorded_sha, expected_commit],
        capture_output=True,
    )
    if anc.returncode != 0:
        return False, f"not-ancestor:{recorded_sha}"
    diff = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_root, "diff", "--quiet", recorded_sha, expected_commit, "--", *CODE_TREE_PATHS],
        capture_output=True,
    )
    if diff.returncode != 0:
        return False, f"tree-diff:{recorded_sha}"
    return True, ""

recorded_commit = data.get("commit_sha", "")
rec_ok, rec_reason = commit_matches_expected(recorded_commit)
commit_mismatch = not rec_ok
total_expected = len(required_os) * len(required_profiles)

targets = data.get("targets", {})
docker_ok = []
docker_bad = []
real_ok = []
real_bad = []
stale_targets = []
unverified_targets = []
tier_commit_mismatches = []
missing_profiles = []
missing_flags = []

def eval_profile(os_name, tier_name, pid, p_info):
    label = f"{os_name}:{pid}"
    status = p_info.get("status", "PENDING")
    tested = p_info.get("tested", False)
    t_hash = p_info.get("code_tree_hash", "")
    t_attested = p_info.get("attested_by", "")
    t_commit = p_info.get("commit_sha", "")

    if status != "PASS" or tested is not True:
        return False, f"{label}({status})"
    if t_attested not in allowed_attestors:
        unverified_targets.append(f"{label}:{tier_name}({t_attested or 'missing'})")
        return False, f"{label}(UNVERIFIED_ATTESTOR)"
    t_ok, t_reason = commit_matches_expected(t_commit)
    if not t_ok:
        tier_commit_mismatches.append(f"{label}:{tier_name}({t_reason})")
        return False, f"{label}(COMMIT_MISMATCH)"
    if t_hash != current_tree_hash:
        stale_targets.append(f"{label}:{tier_name}")
        return False, f"{label}(STALE_HASH)"
    if tier_name == "real_host_e2e":
        if p_info.get("verify_reboot") is not True or p_info.get("verify_live") is not True:
            missing_flags.append(f"{label}(reboot={p_info.get('verify_reboot')},live={p_info.get('verify_live')})")
            return False, f"{label}(MISSING_REBOOT_OR_LIVE)"
    return True, label

for os_name in required_os:
    info = targets.get(os_name, {})
    for tier_name, ok_list, bad_list in (
        ("docker_smoke", docker_ok, docker_bad),
        ("real_host_e2e", real_ok, real_bad),
    ):
        tier_obj = info.get(tier_name, {})
        profiles_map = tier_obj.get("profiles")
        if not isinstance(profiles_map, dict):
            missing_profiles.append(f"{os_name}:{tier_name}(MISSING_PROFILES)")
            for pid in required_profiles:
                bad_list.append(f"{os_name}:{pid}(MISSING_PROFILES)")
            continue
        for pid in required_profiles:
            p_ok, p_label = eval_profile(os_name, tier_name, pid, profiles_map.get(pid, {}))
            if p_ok:
                ok_list.append(p_label)
            else:
                bad_list.append(p_label)

hash_prefix_len = 16
print(f"CURRENT_CODE_TREE_HASH : {current_tree_hash[:hash_prefix_len]}...")
if expected_commit:
    print(f"EXPECTED_COMMIT        : {expected_commit}")
    print(f"RECORDED_COMMIT        : {recorded_commit or 'none'}")
print(f"REQUIRED_PROFILES      : {len(required_profiles)} ({', '.join(required_profiles)})")
print(f"DOCKER_SMOKE           : {len(docker_ok)}/{total_expected}")
print(f"REAL_HOST_E2E          : {len(real_ok)}/{total_expected}")
if commit_mismatch:
    print(f"COMMIT_SHA_MISMATCH    : expected '{expected_commit}', recorded '{recorded_commit or 'none'}' ({rec_reason})")
if missing_profiles:
    print("SCHEMA_MISSING_PROFILES: " + ", ".join(missing_profiles))
if tier_commit_mismatches:
    print("TIER_COMMIT_MISMATCH   : " + ", ".join(tier_commit_mismatches))
if missing_flags:
    print("MISSING_VERIFY_FLAGS   : " + ", ".join(missing_flags))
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
    and not missing_profiles
    and not tier_commit_mismatches
    and not missing_flags
    and not unverified_targets
    and len(docker_ok) == total_expected
    and len(real_ok) == total_expected
):
    sys.exit(0)
sys.exit(1)
PYEOF
}
