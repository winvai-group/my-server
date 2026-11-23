#!/bin/bash
# ==============================================================================
# .agents/scripts/release-version.sh
# Purpose: Semantic versioning management, automated changelog generation,
#          and Git release tagging (vMAJOR.MINOR.PATCH).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
VERSION_FILE="${REPO_ROOT}/VERSION"
CHANGELOG_FILE="${REPO_ROOT}/CHANGELOG.md"

BUMP_TYPE=""
EXPLICIT_VERSION=""
CREATE_TAG=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -b, --bump <patch|minor|major>  Bump version component
  -s, --set <X.Y.Z>               Set explicit semantic version
  -t, --tag                       Create annotated git tag (vX.Y.Z)
  -c, --current                   Show current version
  -h, --help                      Show this help message

Examples:
  $0 --bump patch --tag
  $0 --set 1.2.0 --tag
EOF
    exit "${exit_code}"
}

get_current_version() {
    if [[ -f "${VERSION_FILE}" ]]; then
        tr -d '[:space:]' < "${VERSION_FILE}"
    else
        echo "1.0.0"
    fi
}

validate_semver() {
    local ver="$1"
    if [[ ! "${ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        log_fatal "Invalid SemVer format: '${ver}'. Expected format: X.Y.Z or X.Y.Z-tag"
    fi
}

bump_semver() {
    local current="$1"
    local type="$2"

    local major minor patch
    IFS='.' read -r major minor patch <<< "${current%%-*}"

    case "${type}" in
        major)
            major=$((major + 1))
            minor=0
            patch=0
            ;;
        minor)
            minor=$((minor + 1))
            patch=0
            ;;
        patch)
            patch=$((patch + 1))
            ;;
        *)
            log_fatal "Unknown bump type: ${type}. Must be patch, minor, or major."
            ;;
    esac

    echo "${major}.${minor}.${patch}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -b | --bump)
            BUMP_TYPE="$2"
            shift 2
            ;;
        -s | --set)
            EXPLICIT_VERSION="$2"
            shift 2
            ;;
        -t | --tag)
            CREATE_TAG=true
            shift 1
            ;;
        -c | --current)
            get_current_version
            exit "${EXIT_CODE_SUCCESS}"
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

CURRENT_VER="$(get_current_version)"
NEW_VER="${CURRENT_VER}"

if [[ -n "${EXPLICIT_VERSION}" ]]; then
    validate_semver "${EXPLICIT_VERSION}"
    NEW_VER="${EXPLICIT_VERSION}"
elif [[ -n "${BUMP_TYPE}" ]]; then
    NEW_VER="$(bump_semver "${CURRENT_VER}" "${BUMP_TYPE}")"
fi

if [[ "${NEW_VER}" != "${CURRENT_VER}" || ! -f "${VERSION_FILE}" ]]; then
    log_info "Updating version: ${CURRENT_VER} -> ${NEW_VER}"
    echo "${NEW_VER}" > "${VERSION_FILE}"
    log_success "Updated ${VERSION_FILE} to ${NEW_VER}"

    # Update CHANGELOG.md
    DATE_STR="$(date -u +'%Y-%m-%d')"
    if [[ ! -f "${CHANGELOG_FILE}" ]]; then
        cat << EOF > "${CHANGELOG_FILE}"
# Changelog
All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [${NEW_VER}] - ${DATE_STR}
### Added
- Initial production release with cross-distro hardening and verification.
EOF
    else
        python3 -c "
import sys, re
cl_path, new_ver, date_str = sys.argv[1], sys.argv[2], sys.argv[3]
with open(cl_path, 'r', encoding='utf-8') as f:
    content = f.read()

new_header = f'## [{new_ver}] - {date_str}'
new_body = f'### Summary\n- Automated release update to version {new_ver}.\n'

if '## [Unreleased]' in content:
    pattern = r'(## \[Unreleased\][^\n]*\n)'
    replacement = rf'\1\n{new_header}\n{new_body}\n'
    updated = re.sub(pattern, replacement, content, count=1)
elif re.search(r'\n##\s+', content):
    pattern = r'(\n##\s+)'
    replacement = rf'\n{new_header}\n{new_body}\1'
    updated = re.sub(pattern, replacement, content, count=1)
else:
    updated = content + f'\n\n{new_header}\n{new_body}\n'

with open(cl_path, 'w', encoding='utf-8') as f:
    f.write(updated)
" "${CHANGELOG_FILE}" "${NEW_VER}" "${DATE_STR}"
    fi
    log_success "Updated ${CHANGELOG_FILE}"

    # Stage and commit updated release files if inside git repository
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
        git -C "${REPO_ROOT}" add "${VERSION_FILE}" "${CHANGELOG_FILE}"
        log_success "Staged ${VERSION_FILE} and ${CHANGELOG_FILE} in git index"
        if ! git -C "${REPO_ROOT}" diff --cached --quiet; then
            git -C "${REPO_ROOT}" commit -m "chore(release): bump version to ${NEW_VER}"
            log_success "Committed release preparation changes for v${NEW_VER}"
        fi
    fi
fi

if [[ "${CREATE_TAG}" == true ]]; then
    TAG_NAME="v${NEW_VER}"
    log_info "Creating Git release tag: ${TAG_NAME}"
    if [[ -n "$(git -C "${REPO_ROOT}" tag -l "${TAG_NAME}")" ]]; then
        log_warn "Git tag ${TAG_NAME} already exists."
    else
        git -C "${REPO_ROOT}" tag -a "${TAG_NAME}" -m "Release ${TAG_NAME}"
        log_success "Created annotated Git tag: ${TAG_NAME}"
    fi
fi
