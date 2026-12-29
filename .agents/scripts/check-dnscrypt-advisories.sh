#!/bin/bash
# ==============================================================================
# .agents/scripts/check-dnscrypt-advisories.sh
# Purpose: Fail-closed check for published CRITICAL/HIGH GitHub Security
#          Advisories affecting DNSCrypt/dnscrypt-proxy (WP-02).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"

CONSTANTS_FILE="${REPO_ROOT}/lib/constants.sh"
ADVISORY_REPO="DNSCrypt/dnscrypt-proxy"
MOCK_ADVISORIES=""

usage() {
    cat << EOF
Usage: ${0##*/} [OPTIONS]

Options:
  --constants <path>         Path to lib/constants.sh (default: repo lib/constants.sh)
  --repo <owner/name>        Upstream GitHub repository (default: ${ADVISORY_REPO})
  --mock-advisories <file>   Read mocked advisory JSON array for offline unit tests
  -h, --help                 Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --constants)
            [[ $# -ge 2 ]] || usage 2
            CONSTANTS_FILE="$2"
            shift 2
            ;;
        --repo)
            [[ $# -ge 2 ]] || usage 2
            ADVISORY_REPO="$2"
            shift 2
            ;;
        --mock-advisories)
            [[ $# -ge 2 ]] || usage 2
            MOCK_ADVISORIES="$2"
            shift 2
            ;;
        -h | --help)
            usage 0
            ;;
        *)
            log_error "Unknown option: $1"
            usage 2
            ;;
    esac
done

if [[ ! -f "${CONSTANTS_FILE}" ]]; then
    log_fatal "Constants file not found: '${CONSTANTS_FILE}' (fail-closed)."
fi

# shellcheck source=lib/constants.sh
source "${CONSTANTS_FILE}"

if [[ -z "${DNSCRYPT_UPSTREAM_VERSION:-}" ]]; then
    log_fatal "DNSCRYPT_UPSTREAM_VERSION is empty in '${CONSTANTS_FILE}' (fail-closed)."
fi

python3 - "${ADVISORY_REPO}" "${DNSCRYPT_UPSTREAM_VERSION}" "${MOCK_ADVISORIES}" << 'PYEOF'
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

advisory_repo, pinned_ver, mock_path = sys.argv[1:4]
endpoint = f"repos/{advisory_repo}/security-advisories"

def fetch_advisories():
    if mock_path:
        with open(mock_path, "r", encoding="utf-8") as f:
            return json.load(f)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    gh_bin = shutil.which("gh")
    if gh_bin:
        res = subprocess.run(  # noqa: S603  # justified: resolved gh binary with fixed argv list, shell=False
            [gh_bin, "api", endpoint],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return json.loads(res.stdout)
        sys.stderr.write(f"WARN: gh api {endpoint} failed (rc={res.returncode}): {res.stderr.strip()}\n")
    url = f"https://api.github.com/{endpoint}"
    req = urllib.request.Request(  # noqa: S310  # justified: hardcoded https://api.github.com endpoint
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "linux-hardening-setup-advisory-gate",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310  # justified: hardcoded https://api.github.com endpoint
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP status {resp.status} for {url}")
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Failed querying {endpoint}: {exc}") from exc

try:
    advisories = fetch_advisories()
except Exception as exc:
    sys.stderr.write(f"::error::Advisory gate failed closed ({advisory_repo}@{pinned_ver}): {exc}\n")
    sys.exit(1)

if not isinstance(advisories, list):
    sys.stderr.write(f"::error::Unexpected non-list advisory payload for {advisory_repo} (fail-closed).\n")
    sys.exit(1)

blocking = []
for adv in advisories:
    if not isinstance(adv, dict):
        sys.stderr.write("::error::Malformed advisory entry (expected JSON object, fail-closed).\n")
        sys.exit(1)
    sev = str(adv.get("severity") or "").strip().lower()
    if sev in ("critical", "high"):
        adv_id = adv.get("ghsa_id") or adv.get("cve_id") or "unknown"
        summary = str(adv.get("summary") or "").strip()
        adv_url = str(adv.get("html_url") or "")
        blocking.append((sev.upper(), adv_id, summary, adv_url))

if blocking:
    sys.stderr.write(
        f"::error::Found {len(blocking)} blocking CRITICAL/HIGH security advisory(ies) "
        f"for {advisory_repo} (pinned {pinned_ver}):\n"
    )
    for sev, adv_id, summary, adv_url in blocking:
        suffix = f" ({adv_url})" if adv_url else ""
        sys.stderr.write(f"  - [{sev}] {adv_id}: {summary}{suffix}\n")
    sys.exit(1)

print(
    f"Advisory gate PASSED: 0 CRITICAL/HIGH published advisories for "
    f"{advisory_repo} (pinned {pinned_ver}, inspected {len(advisories)} total)."
)
PYEOF
