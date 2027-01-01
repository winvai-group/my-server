#!/bin/bash
# ==============================================================================
# .agents/scripts/build-release-bundle.sh
# Purpose: Build the allowlisted, deterministic distribution tarball and
#          optional staging directory shared by CI (SBOM/Trivy scan) and
#          Release Publisher (release.yml) — zero duplication.
# ==============================================================================
set -euo pipefail

OUTPUT_ARCHIVE=""
STAGE_DIR=""
CANONICAL_ARCHIVE=""
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

usage() {
    cat >&2 << EOF
Usage: ${0##*/} --output <archive.tar.gz> [OPTIONS]

Options:
  --output <path>       Destination versioned tarball path (required)
  --canonical <path>    Optional copy path for canonical tarball name
  --stage-dir <dir>     Optional directory to extract the allowlisted bundle into
  --repo-root <dir>     Source repository root (default: ${REPO_ROOT})
  -h, --help            Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            [[ $# -ge 2 ]] || usage 2
            OUTPUT_ARCHIVE="$2"
            shift 2
            ;;
        --canonical)
            [[ $# -ge 2 ]] || usage 2
            CANONICAL_ARCHIVE="$2"
            shift 2
            ;;
        --stage-dir)
            [[ $# -ge 2 ]] || usage 2
            STAGE_DIR="$2"
            shift 2
            ;;
        --repo-root)
            [[ $# -ge 2 ]] || usage 2
            REPO_ROOT="$2"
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

if [[ -z "${OUTPUT_ARCHIVE}" ]]; then
    printf 'ERROR: --output is required.\n' >&2
    usage 2
fi

ALLOWLIST=(
    deploy.sh
    setup.sh
    VERSION
    LICENSE
    README.md
    README_RU.md
    config/server.conf.example
    lib
    templates
)

for entry in "${ALLOWLIST[@]}"; do
    if [[ ! -e "${REPO_ROOT}/${entry}" ]]; then
        printf 'ERROR: Required allowlisted bundle entry missing: %s\n' "${REPO_ROOT}/${entry}" >&2
        exit 1
    fi
done

TMP_ARCHIVE="$(mktemp -p "${RUNNER_TEMP:-/tmp}")"
trap 'rm -f "${TMP_ARCHIVE}"' EXIT

# Strict allowlist of runtime files only (excludes .git, .github, .agents, tests, coverage, *.conf, secrets).
# Pipe through gzip -n to omit build timestamp from gzip header for reproducible SHA-256 digests.
tar -C "${REPO_ROOT}" \
    --sort=name \
    --mtime='UTC 1970-01-01' \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    --exclude='*.conf' \
    --exclude='.env' \
    --exclude='.env.*' \
    --exclude='id_*' \
    --exclude='*.pem' \
    --exclude='*.key' \
    --exclude='known_hosts' \
    --exclude='*.log' \
    --exclude='*.swp' \
    -cf - \
    "${ALLOWLIST[@]}" \
    | gzip -n > "${TMP_ARCHIVE}"

mv "${TMP_ARCHIVE}" "${OUTPUT_ARCHIVE}"
trap - EXIT

if [[ -n "${CANONICAL_ARCHIVE}" ]]; then
    cp "${OUTPUT_ARCHIVE}" "${CANONICAL_ARCHIVE}"
fi

if [[ -n "${STAGE_DIR}" ]]; then
    mkdir -p "${STAGE_DIR}"
    tar -xzf "${OUTPUT_ARCHIVE}" -C "${STAGE_DIR}"
fi
