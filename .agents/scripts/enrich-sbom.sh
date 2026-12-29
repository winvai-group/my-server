#!/bin/bash
# ==============================================================================
# .agents/scripts/enrich-sbom.sh
# Purpose: Normalize and enrich a CycloneDX JSON SBOM produced by Syft/anchore
#          for linux-hardening-setup so that release SBOMs:
#            - contain zero ephemeral /tmp/* build paths,
#            - identify the application name and SemVer cleanly,
#            - include real runtime supply-chain dependencies sourced directly
#              from lib/constants.sh (Zero Magic Numbers),
#            - are bit-for-bit reproducible (deterministic timestamp & UUIDv5),
#            - pass strict fail-closed structural validation.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

SBOM_FILE=""
RELEASE_VERSION=""
ARCHIVE_FILE=""
SOURCE_COMMIT=""
CONSTANTS_FILE="${REPO_ROOT}/lib/constants.sh"
PROJECT_NAME="linux-hardening-setup"
REPO_SLUG="winvai-group/my-server"

usage() {
    cat >&2 << EOF
Usage: ${0##*/} --sbom <path> --version <X.Y.Z> --archive <path> [OPTIONS]

Options:
  --sbom <path>         Path to input/output CycloneDX JSON file (updated in place)
  --version <X.Y.Z>     Release SemVer string
  --archive <path>      Path to built release tarball (for deterministic serialNumber)
  --commit <sha>        Git commit SHA for deterministic timestamp (default: HEAD)
  --constants <path>    Path to lib/constants.sh (default: repo lib/constants.sh)
  --repo <owner/name>   Repository slug (default: ${REPO_SLUG})
  -h, --help            Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --sbom)
            [[ $# -ge 2 ]] || usage 2
            SBOM_FILE="$2"
            shift 2
            ;;
        --version)
            [[ $# -ge 2 ]] || usage 2
            RELEASE_VERSION="$2"
            shift 2
            ;;
        --archive)
            [[ $# -ge 2 ]] || usage 2
            ARCHIVE_FILE="$2"
            shift 2
            ;;
        --commit)
            [[ $# -ge 2 ]] || usage 2
            SOURCE_COMMIT="$2"
            shift 2
            ;;
        --constants)
            [[ $# -ge 2 ]] || usage 2
            CONSTANTS_FILE="$2"
            shift 2
            ;;
        --repo)
            [[ $# -ge 2 ]] || usage 2
            REPO_SLUG="$2"
            shift 2
            ;;
        -h | --help)
            usage 0
            ;;
        *)
            printf 'ERROR: Unknown option: %s\n' "$1" >&2
            usage 2
            ;;
    esac
done

if [[ -z "${SBOM_FILE}" || -z "${RELEASE_VERSION}" || -z "${ARCHIVE_FILE}" ]]; then
    printf 'ERROR: --sbom, --version, and --archive are required.\n' >&2
    usage 2
fi

if [[ ! "${RELEASE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    printf 'ERROR: Invalid SemVer version: %s\n' "${RELEASE_VERSION}" >&2
    exit 1
fi

for req_file in "${SBOM_FILE}" "${ARCHIVE_FILE}" "${CONSTANTS_FILE}"; do
    if [[ ! -f "${req_file}" ]]; then
        printf 'ERROR: Required file not found: %s\n' "${req_file}" >&2
        exit 1
    fi
done

COMMIT_TIMESTAMP=""
if [[ -n "${SOURCE_COMMIT}" ]]; then
    COMMIT_TIMESTAMP="$(git -C "${REPO_ROOT}" show -s --format=%cI "${SOURCE_COMMIT}")"
else
    SOURCE_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2> /dev/null || echo "")"
    if [[ -n "${SOURCE_COMMIT}" ]]; then
        COMMIT_TIMESTAMP="$(git -C "${REPO_ROOT}" show -s --format=%cI "${SOURCE_COMMIT}")"
    fi
fi

if [[ -z "${COMMIT_TIMESTAMP}" ]]; then
    printf 'ERROR: Unable to determine deterministic commit timestamp.\n' >&2
    exit 1
fi

# Read pinned runtime dependency constants strictly from lib/constants.sh (Zero Magic Numbers)
# shellcheck source=lib/constants.sh
source "${CONSTANTS_FILE}"

ARCHIVE_SHA256="$(sha256sum "${ARCHIVE_FILE}" | awk '{print $1}')"

export DNSCRYPT_UPSTREAM_VERSION \
    DNSCRYPT_SHA256_X86_64 \
    DNSCRYPT_SHA256_ARM64 \
    DNSCRYPT_SHA256_ARM \
    DNSCRYPT_SHA256_I386

SBOM_FILE="${SBOM_FILE}" \
    RELEASE_VERSION="${RELEASE_VERSION}" \
    ARCHIVE_SHA256="${ARCHIVE_SHA256}" \
    COMMIT_TIMESTAMP="${COMMIT_TIMESTAMP}" \
    SOURCE_COMMIT="${SOURCE_COMMIT}" \
    PROJECT_NAME="${PROJECT_NAME}" \
    REPO_SLUG="${REPO_SLUG}" \
    python3 - << 'PYEOF'
import datetime
import json
import os
import re
import sys
import uuid

sbom_path = os.environ["SBOM_FILE"]
version = os.environ["RELEASE_VERSION"]
archive_sha256 = os.environ["ARCHIVE_SHA256"]
raw_ts = os.environ["COMMIT_TIMESTAMP"]
source_commit = os.environ.get("SOURCE_COMMIT", "")
project_name = os.environ["PROJECT_NAME"]
repo_slug = os.environ["REPO_SLUG"]

dnscrypt_ver = os.environ["DNSCRYPT_UPSTREAM_VERSION"]
dnscrypt_hashes = {
    "linux-x86_64": os.environ["DNSCRYPT_SHA256_X86_64"],
    "linux-arm64": os.environ["DNSCRYPT_SHA256_ARM64"],
    "linux-arm": os.environ["DNSCRYPT_SHA256_ARM"],
    "linux-i386": os.environ["DNSCRYPT_SHA256_I386"],
}

# Validate SHA-256 hex strings from lib/constants.sh (fail-closed)
sha_re = re.compile(r"^[0-9a-f]{64}$")
if not sha_re.match(archive_sha256):
    sys.stderr.write(f"ERROR: Invalid archive SHA-256: {archive_sha256}\n")
    sys.exit(1)
for arch, digest in dnscrypt_hashes.items():
    if not sha_re.match(digest):
        sys.stderr.write(f"ERROR: Invalid SHA-256 for dnscrypt-proxy ({arch}): {digest}\n")
        sys.exit(1)

# Normalize ISO-8601 commit timestamp to deterministic UTC Z format
if raw_ts.endswith("Z"):
    dt = datetime.datetime.fromisoformat(raw_ts[:-1]).replace(tzinfo=datetime.timezone.utc)
else:
    dt = datetime.datetime.fromisoformat(raw_ts).astimezone(datetime.timezone.utc)
norm_ts = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

# Deterministic UUIDv5 serialNumber bound to repo, version, and tarball digest
seed = f"https://github.com/{repo_slug}/releases/tag/v{version}#{archive_sha256}"
serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, seed)

with open(sbom_path, "r", encoding="utf-8") as f:
    sbom = json.load(f)

if sbom.get("bomFormat") != "CycloneDX":
    sys.stderr.write(f"ERROR: Expected bomFormat 'CycloneDX', got {sbom.get('bomFormat')!r}\n")
    sys.exit(1)

# Normalize CycloneDX specVersion 1.7 -> 1.6 for compatibility with Trivy SBOM decoder
# (all emitted fields strictly conform to CycloneDX 1.4-1.6).
if sbom.get("specVersion") == "1.7":
    sbom["specVersion"] = "1.6"
    if isinstance(sbom.get("$schema"), str) and "bom-1.7.schema.json" in sbom["$schema"]:
        sbom["$schema"] = sbom["$schema"].replace("bom-1.7.schema.json", "bom-1.6.schema.json")

sbom["serialNumber"] = f"urn:uuid:{serial_uuid}"
sbom["version"] = 1

metadata = sbom.setdefault("metadata", {})
metadata["timestamp"] = norm_ts
metadata["component"] = {
    "bom-ref": f"pkg:generic/{project_name}@{version}",
    "type": "application",
    "name": project_name,
    "version": version,
    "purl": f"pkg:generic/{project_name}@{version}",
    "hashes": [{"alg": "SHA-256", "content": archive_sha256}],
    "externalReferences": [
        {
            "type": "vcs",
            "url": f"https://github.com/{repo_slug}",
        }
    ],
}

props = [
    {"name": "target_os", "value": "ubuntu-24.04"},
    {"name": "target_os", "value": "ubuntu-26.04"},
]
if source_commit:
    props.append({"name": "source_commit", "value": source_commit})
metadata["properties"] = sorted(props, key=lambda p: (p["name"], p["value"]))

existing_components = sbom.get("components")
if not isinstance(existing_components, list):
    existing_components = []

# Remove any stale /tmp paths or duplicate dnscrypt-proxy records before adding canonical entries
cleaned = []
for comp in existing_components:
    comp_name = str(comp.get("name", ""))
    comp_ref = str(comp.get("bom-ref", ""))
    if comp_name.startswith("/tmp/") or comp_ref.startswith("pkg:github/DNSCrypt/dnscrypt-proxy@"):  # noqa: S108  # justified: filtering stale build paths, not creating temp files
        continue
    cleaned.append(comp)

for arch in sorted(dnscrypt_hashes):
    digest = dnscrypt_hashes[arch]
    # Upstream dnscrypt-proxy release archives use underscore (linux_x86_64), matching lib/phase5_doh_nginx.sh.
    tarball_arch = arch.replace("linux-", "linux_", 1)
    tarball_name = f"dnscrypt-proxy-{tarball_arch}-{dnscrypt_ver}.tar.gz"
    cleaned.append(
        {
            "bom-ref": f"pkg:github/DNSCrypt/dnscrypt-proxy@{dnscrypt_ver}?arch={arch}",
            "type": "application",
            "name": "dnscrypt-proxy",
            "version": dnscrypt_ver,
            "scope": "optional",
            "purl": f"pkg:github/DNSCrypt/dnscrypt-proxy@{dnscrypt_ver}?arch={arch}",
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "arch_bundle", "value": arch},
                {"name": "fetch_mode", "value": "runtime-pinned-binary"},
            ],
            "externalReferences": [
                {
                    "type": "distribution",
                    "url": f"https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/{dnscrypt_ver}/{tarball_name}",
                }
            ],
        }
    )

sbom["components"] = sorted(cleaned, key=lambda c: (c.get("name", ""), c.get("bom-ref", "")))

serialized = json.dumps(sbom, indent=2, sort_keys=True) + "\n"

# Fail-closed validation: no ephemeral /tmp paths, valid dnscrypt-proxy archive URLs, non-empty components
if "/tmp/" in serialized:  # noqa: S108  # justified: validation check forbidding ephemeral paths in SBOM output
    sys.stderr.write("ERROR: Enriched SBOM still contains ephemeral '/tmp/' path.\n")
    sys.exit(1)
if "dnscrypt-proxy-linux-" in serialized:
    sys.stderr.write("ERROR: Enriched SBOM contains broken hyphenated dnscrypt-proxy archive URL (expected linux_).\n")
    sys.exit(1)
if not sbom["components"]:
    sys.stderr.write("ERROR: Enriched SBOM has zero components (fail-closed).\n")
    sys.exit(1)

tmp_out = f"{sbom_path}.tmp"
with open(tmp_out, "w", encoding="utf-8") as f:
    f.write(serialized)
os.replace(tmp_out, sbom_path)
PYEOF
