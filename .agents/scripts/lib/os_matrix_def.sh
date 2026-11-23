#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/os_matrix_def.sh
# Purpose: Canonical OS test matrix definitions and state querying.
# ==============================================================================

# Include guard
if [[ -n "${_AGENTS_LIB_OS_MATRIX_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_OS_MATRIX_LOADED=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/common.sh"

# Canonical list of required test targets for production verification
readonly REQUIRED_OS_TARGETS=(
    "ubuntu-22.04"
    "ubuntu-24.04"
    "ubuntu-26.04"
    "debian-11"
    "debian-12"
    "debian-13"
    "almalinux-9"
    "almalinux-10.2"
    "centos-9-stream"
    "fedora-45"
)

get_matrix_state_file() {
    local repo_root
    repo_root="$(get_repo_root)"
    echo "${repo_root}/.agents/knowledge/os-matrix-state.json"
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
        cat << EOF > "${state_file}"
{
  "last_updated": "$(date -u +'%Y-%m-%dT%H:%M:%SZ')",
  "commit_sha": "",
  "targets": {
    "ubuntu-22.04": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Ubuntu 22.04 LTS" },
    "ubuntu-24.04": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Ubuntu 24.04 LTS (systemd socket activation, missing rsyslog)" },
    "ubuntu-26.04": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Ubuntu 26.04 LTS" },
    "debian-11": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Debian 11 (Bullseye)" },
    "debian-12": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Debian 12 (Bookworm - missing rsyslog)" },
    "debian-13": { "family": "debian", "tested": false, "status": "PENDING", "last_run": null, "notes": "Debian 13 (Trixie - no bsdmainutils, systemd backend)" },
    "almalinux-9": { "family": "rhel", "tested": false, "status": "PENDING", "last_run": null, "notes": "AlmaLinux 9 (RHEL 9 binary compatible, DNF4, SELinux)" },
    "almalinux-10.2": { "family": "rhel", "tested": false, "status": "PENDING", "last_run": null, "notes": "AlmaLinux 10.2 (RHEL 10 baseline, DNF5, SELinux)" },
    "centos-9-stream": { "family": "rhel", "tested": false, "status": "PENDING", "last_run": null, "notes": "CentOS Stream 9 (upstream mirror fallback, DNF4)" },
    "fedora-45": { "family": "rhel", "tested": false, "status": "PENDING", "last_run": null, "notes": "Fedora 45 (DNF5, strict SELinux, firewalld)" }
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

    init_matrix_state_if_missing
    local state_file
    state_file="$(get_matrix_state_file)"

    python3 -c "
import json, sys
state_file = sys.argv[1]
target = sys.argv[2]
status = sys.argv[3]
commit_sha = sys.argv[4]
details = sys.argv[5]

with open(state_file, 'r', encoding='utf-8') as f:
    data = json.load(f)

data['commit_sha'] = commit_sha
import datetime
data['last_updated'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

if 'targets' not in data:
    data['targets'] = {}

if target in data['targets']:
    data['targets'][target]['tested'] = (status == 'PASS')
    data['targets'][target]['status'] = status
    data['targets'][target]['last_run'] = data['last_updated']
    if details:
        data['targets'][target]['details'] = details

with open(state_file, 'w', encoding='utf-8') as f:
    json.dump(data, f, indent=2)
" "${state_file}" "${target}" "${status}" "${commit_sha}" "${details}"
}

verify_all_targets_passed() {
    local expected_commit="$1"
    init_matrix_state_if_missing
    local state_file
    state_file="$(get_matrix_state_file)"

    python3 -c "
import json, sys
state_file = sys.argv[1]
expected_commit = sys.argv[2]

with open(state_file, 'r', encoding='utf-8') as f:
    data = json.load(f)

targets = data.get('targets', {})
failed = []
pending = []
passed = []

required = [
    'ubuntu-22.04', 'ubuntu-24.04', 'ubuntu-26.04',
    'debian-11', 'debian-12', 'debian-13',
    'almalinux-9', 'almalinux-10.2',
    'centos-9-stream', 'fedora-45'
]

recorded_sha = data.get('commit_sha', '')
for t in required:
    item = targets.get(t, {})
    status = item.get('status', 'PENDING')
    if status == 'PASS':
        passed.append(t)
    elif status == 'FAIL':
        failed.append(t)
    else:
        pending.append(t)

print(f'PASSED: {len(passed)}/{len(required)}')
if failed:
    print('FAILED_TARGETS: ' + ', '.join(failed))
if pending:
    print('PENDING_TARGETS: ' + ', '.join(pending))
is_sha_valid = (not expected_commit or recorded_sha == expected_commit)
if not is_sha_valid and recorded_sha and expected_commit:
    import subprocess, os
    try:
        repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(state_file))))
        # Allow commits where executable hardening codebase is identical to recorded verified commit
        diff = subprocess.check_output(
            ['git', '-C', repo_root, 'diff', '--name-only', recorded_sha, expected_commit, '--',
             'deploy.sh', 'setup.sh', 'lib/', 'templates/', 'tests/', 'config/server.conf.example'],
            stderr=subprocess.DEVNULL
        ).decode().strip()
        if not diff:
            is_sha_valid = True
    except Exception:
        pass

if not is_sha_valid and expected_commit:
    print(f'SHA_MISMATCH: recorded={recorded_sha} expected={expected_commit}')

if len(passed) == len(required) and is_sha_valid:
    sys.exit(0)
else:
    sys.exit(1)
" "${state_file}" "${expected_commit}"
}
