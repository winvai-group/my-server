#!/bin/bash
# ==============================================================================
# .agents/scripts/check-upstream-pins.sh
# Purpose: Read-only audit of non-Dependabot pinned dependencies:
#            - ACTIONLINT_VERSION (and native ubuntu-26.04 support trigger)
#            - RUFF_VERSION (from ci.yml / audit-inline-python docs)
#            - DNSCRYPT_UPSTREAM_VERSION (+ GitHub Security Advisories!)
#            - Container image @sha256: digests in workflows & scripts
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"

FORMAT="text"
STRICT=false
CI_FILE="${REPO_ROOT}/.github/workflows/ci.yml"
CONSTANTS_FILE="${REPO_ROOT}/lib/constants.sh"
SKIP_IMAGES=false
MOCK_RELEASES_JSON=""

usage() {
    cat << EOF
Usage: ${0##*/} [OPTIONS]

Options:
  --format <text|markdown>  Output format (default: text)
  --strict                  Exit non-zero if outdated pins or published advisories are found
  --ci-file <path>          Override path to ci.yml (default: .github/workflows/ci.yml)
  --constants <path>        Override path to lib/constants.sh (default: lib/constants.sh)
  --skip-images             Skip Docker Registry manifest digest inspection
  --mock-releases <file>    Read mocked release/advisory JSON for offline testing
  -h, --help                Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --format)
            [[ $# -ge 2 ]] || usage 2
            FORMAT="$2"
            shift 2
            ;;
        --strict)
            STRICT=true
            shift 1
            ;;
        --ci-file)
            [[ $# -ge 2 ]] || usage 2
            CI_FILE="$2"
            shift 2
            ;;
        --constants)
            [[ $# -ge 2 ]] || usage 2
            CONSTANTS_FILE="$2"
            shift 2
            ;;
        --skip-images)
            SKIP_IMAGES=true
            shift 1
            ;;
        --mock-releases)
            [[ $# -ge 2 ]] || usage 2
            MOCK_RELEASES_JSON="$2"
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

if [[ "${FORMAT}" != "text" && "${FORMAT}" != "markdown" ]]; then
    log_fatal "Unsupported --format '${FORMAT}' (expected text or markdown)."
fi

python3 - "${REPO_ROOT}" "${CI_FILE}" "${CONSTANTS_FILE}" "${FORMAT}" "${STRICT}" "${SKIP_IMAGES}" "${MOCK_RELEASES_JSON}" << 'PYEOF'
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

repo_root, ci_file, constants_file, out_format, strict_s, skip_images_s, mock_path = sys.argv[1:8]
strict = strict_s == "true"
skip_images = skip_images_s == "true"

def read_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def extract_const(text, name):
    m = re.search(rf'^\s*(?:readonly\s+)?{re.escape(name)}[:=]\s*["\']?([^"\'\s#]+)["\']?', text, re.MULTILINE)
    return m.group(1) if m else ""

ci_txt = read_file(ci_file)
const_txt = read_file(constants_file)

pinned = {
    "rhysd/actionlint": extract_const(ci_txt, "ACTIONLINT_VERSION"),
    "astral-sh/ruff": extract_const(ci_txt, "RUFF_VERSION"),
    "zizmorcore/zizmor": extract_const(ci_txt, "ZIZMOR_VERSION"),
    "DNSCrypt/dnscrypt-proxy": extract_const(const_txt, "DNSCRYPT_UPSTREAM_VERSION"),
}

def gh_api_json(endpoint):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    gh_bin = shutil.which("gh")
    if gh_bin:
        cmd = [gh_bin, "api", endpoint]
        res = subprocess.run(cmd, capture_output=True, text=True)  # noqa: S603  # justified: resolved gh binary with fixed argv list, shell=False
        if res.returncode == 0:
            return json.loads(res.stdout)
    url = f"https://api.github.com/{endpoint.lstrip('/')}"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "linux-hardening-setup-pins-check"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Failed querying {endpoint}: {exc}") from exc

def norm_ver(v):
    return (v or "").strip().lstrip("v")

mock_data = json.loads(read_file(mock_path)) if mock_path else None

rows = []
outdated_or_advisory = False
errors = []

for repo, cur_ver in pinned.items():
    if not cur_ver:
        if repo == "astral-sh/ruff":
            rows.append((repo, "UNPINNED", "n/a", "WARN", "RUFF_VERSION not set in ci.yml"))
            outdated_or_advisory = True
        else:
            errors.append(f"Could not extract pinned version for {repo}")
            rows.append((repo, "MISSING", "n/a", "ERROR", "Pin missing in config"))
        continue
    try:
        if mock_data is not None:
            rel = mock_data["releases"][repo]
            advs = mock_data.get("advisories", {}).get(repo, [])
        else:
            rel = gh_api_json(f"repos/{repo}/releases/latest")
            advs = gh_api_json(f"repos/{repo}/security-advisories") if repo == "DNSCrypt/dnscrypt-proxy" else []
    except RuntimeError as exc:
        errors.append(str(exc))
        rows.append((repo, cur_ver, "ERROR", "ERROR", str(exc)))
        continue

    latest_ver = norm_ver(rel.get("tag_name", ""))
    cur_norm = norm_ver(cur_ver)
    notes = []
    status = "UP_TO_DATE"
    if cur_norm != latest_ver:
        status = "UPDATE_AVAILABLE"
        outdated_or_advisory = True
    if repo == "rhysd/actionlint":
        body = str(rel.get("body") or "")
        if "ubuntu-26.04" in body:
            notes.append("ubuntu-26.04 mentioned in release notes; check removing .github/actionlint.yaml")
            outdated_or_advisory = True
    if repo == "DNSCrypt/dnscrypt-proxy" and isinstance(advs, list) and advs:
        high_advs = [a.get("ghsa_id") or a.get("cve_id") or "advisory" for a in advs if a.get("severity") in ("critical", "high", "medium")]
        if high_advs:
            notes.append(f"Published advisories: {', '.join(high_advs[:3])}")
            status = "ADVISORY_CHECK"
            outdated_or_advisory = True
    rows.append((repo, cur_ver, latest_ver, status, "; ".join(notes) or "-"))

# Discover container image digests pinned across repo workflows & scripts
IMAGE_RE = re.compile(r"([a-z0-9._/-]+:[a-zA-Z0-9._-]+)@(sha256:[0-9a-f]{64})")
discovered_images = {}
for rel_dir in (".github/workflows", ".agents/scripts"):
    base = os.path.join(repo_root, rel_dir)
    if not os.path.isdir(base):
        continue
    for dp, _, fns in os.walk(base):
        for fn in sorted(fns):
            if not fn.endswith((".yml", ".yaml", ".sh")):
                continue
            full_path = os.path.join(dp, fn)
            rel_path = os.path.relpath(full_path, repo_root).replace(os.sep, "/")
            txt = read_file(full_path)
            for img_tag, digest in IMAGE_RE.findall(txt):
                by_digest = discovered_images.setdefault(img_tag, {})
                files = by_digest.setdefault(digest, [])
                if rel_path not in files:
                    files.append(rel_path)

ACCEPT_MANIFEST_HEADERS = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json"
)

def parse_image_ref(img_tag):
    name, tag = img_tag.split(":", 1)
    parts = name.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repo_name = parts[0], parts[1]
    elif "/" not in name:
        registry, repo_name = "registry-1.docker.io", f"library/{name}"
    else:
        registry, repo_name = "registry-1.docker.io", name
    return registry, repo_name, tag

def parse_www_authenticate_bearer(header_val):
    if not header_val or not header_val.lower().startswith("bearer "):
        return "", {}
    params = dict(re.findall(r'([a-zA-Z0-9_-]+)="([^"]*)"', header_val[7:]))
    realm = params.pop("realm", "")
    return realm, params

def inspect_image_digest_once(img_tag):
    docker_bin = shutil.which("docker")
    if docker_bin:
        res = subprocess.run(  # noqa: S603  # justified: resolved docker binary with fixed argv list, shell=False
            [docker_bin, "buildx", "imagetools", "inspect", img_tag, "--format", "{{json .Manifest}}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode == 0:
            data = json.loads(res.stdout)
            return data.get("digest", "")
    registry, repo_name, tag = parse_image_ref(img_tag)
    if registry not in ("registry-1.docker.io", "ghcr.io"):
        raise RuntimeError(f"Unsupported registry '{registry}' for OCI fallback lookup ({img_tag})")
    if registry == "registry-1.docker.io":
        tok_url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo_name}:pull"
        with urllib.request.urlopen(tok_url, timeout=15) as tr:  # noqa: S310
            tok = json.loads(tr.read().decode("utf-8"))["token"]
        man_url = f"https://registry-1.docker.io/v2/{repo_name}/manifests/{tag}"
        req = urllib.request.Request(
            man_url,
            method="HEAD",
            headers={"Authorization": f"Bearer {tok}", "Accept": ACCEPT_MANIFEST_HEADERS},
        )
        with urllib.request.urlopen(req, timeout=15) as mr:  # noqa: S310
            return mr.headers.get("Docker-Content-Digest", "")
    # Standard OCI v2 anonymous Bearer challenge flow (e.g., ghcr.io)
    man_url = f"https://{registry}/v2/{repo_name}/manifests/{tag}"
    req = urllib.request.Request(man_url, method="HEAD", headers={"Accept": ACCEPT_MANIFEST_HEADERS})  # noqa: S310  # justified: https:// with allowlisted registry
    try:
        with urllib.request.urlopen(req, timeout=15) as mr:  # noqa: S310
            return mr.headers.get("Docker-Content-Digest", "")
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
        realm, params = parse_www_authenticate_bearer(exc.headers.get("WWW-Authenticate", ""))
        if not realm.startswith("https://"):
            raise RuntimeError(f"Invalid Bearer realm returned by {registry}") from exc
        tok_url = f"{realm}?{urllib.parse.urlencode(params)}"
        with urllib.request.urlopen(tok_url, timeout=15) as tr:  # noqa: S310
            tok_data = json.loads(tr.read().decode("utf-8"))
        tok = tok_data.get("token") or tok_data.get("access_token") or ""
        if not tok:
            raise RuntimeError(f"Empty bearer token returned by {realm}") from exc
        auth_req = urllib.request.Request(  # noqa: S310  # justified: https:// with allowlisted registry
            man_url,
            method="HEAD",
            headers={"Authorization": f"Bearer {tok}", "Accept": ACCEPT_MANIFEST_HEADERS},
        )
        with urllib.request.urlopen(auth_req, timeout=15) as mr:  # noqa: S310
            return mr.headers.get("Docker-Content-Digest", "")

def inspect_image_digest(img_tag, retries=2, delay_sec=3):
    last_exc = None
    for attempt in range(retries + 1):
        try:
            return inspect_image_digest_once(img_tag)
        except Exception as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(delay_sec)
    raise RuntimeError(f"Failed inspecting digest for {img_tag} after {retries + 1} attempt(s): {last_exc}") from last_exc

DIGEST_PREFIX_LEN = 19
ERR_PREVIEW_LEN = 80
image_rows = []
for img_tag in sorted(discovered_images):
    by_digest = discovered_images[img_tag]
    if len(by_digest) > 1:
        drift_desc = "; ".join(
            f"{dig[:DIGEST_PREFIX_LEN]}... ({', '.join(sorted(files))})"
            for dig, files in sorted(by_digest.items())
        )
        image_rows.append((img_tag, "MULTIPLE", "DRIFT", "DRIFT", f"Digest drift across files: {drift_desc}"))
        errors.append(f"Digest drift detected for {img_tag}: {drift_desc}")
        outdated_or_advisory = True
        continue
    if skip_images or mock_data is not None:
        continue
    cur_dig = next(iter(by_digest))
    try:
        latest_dig = inspect_image_digest(img_tag)
        if not latest_dig:
            image_rows.append((img_tag, cur_dig[:DIGEST_PREFIX_LEN] + "...", "UNKNOWN", "ERROR", "Empty digest returned"))
            errors.append(f"Empty digest for {img_tag}")
        elif latest_dig != cur_dig:
            image_rows.append((img_tag, cur_dig[:DIGEST_PREFIX_LEN] + "...", latest_dig[:DIGEST_PREFIX_LEN] + "...", "UPDATE_AVAILABLE", "New multi-arch digest"))
            outdated_or_advisory = True
        else:
            image_rows.append((img_tag, cur_dig[:DIGEST_PREFIX_LEN] + "...", latest_dig[:DIGEST_PREFIX_LEN] + "...", "UP_TO_DATE", "-"))
    except Exception as exc:
        err_msg = str(exc)[:ERR_PREVIEW_LEN]
        image_rows.append((img_tag, cur_dig[:DIGEST_PREFIX_LEN] + "...", "ERROR", "ERROR", err_msg))
        errors.append(f"Registry digest check failed for {img_tag}: {exc}")

if out_format == "markdown":
    bt = chr(96)
    print("### Upstream Non-Dependabot Pins & Advisories")
    print("")
    print("| Dependency | Pinned | Latest | Status | Notes |")
    print("| :--- | :--- | :--- | :--- | :--- |")
    for r in rows + image_rows:
        print(f"| {bt}{r[0]}{bt} | {bt}{r[1]}{bt} | {bt}{r[2]}{bt} | **{r[3]}** | {r[4]} |")
else:
    print(f"{'Dependency':<34} | {'Pinned':<19} | {'Latest':<19} | {'Status':<16} | Notes")
    print("-" * 110)
    for r in rows + image_rows:
        print(f"{r[0]:<34} | {r[1]:<19} | {r[2]:<19} | {r[3]:<16} | {r[4]}")

if errors:
    sys.stderr.write("\nErrors encountered:\n" + "\n".join(f"  - {e}" for e in errors) + "\n")
    sys.exit(1)

if strict and outdated_or_advisory:
    sys.stderr.write("\nERROR: Outdated upstream pin(s) or published advisory detected (--strict).\n")
    sys.exit(1)
PYEOF
