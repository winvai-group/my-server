#!/bin/bash
# ==============================================================================
# .agents/scripts/release-version.sh
# Purpose: Semantic versioning management, automated changelog generation from
#          Conventional Commits, and Git release tagging (vMAJOR.MINOR.PATCH).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="${RELEASE_REPO_ROOT:-$(get_repo_root)}"
resolve_gh_config_dir "${REPO_ROOT}"
VERSION_FILE="${REPO_ROOT}/VERSION"
CHANGELOG_FILE="${REPO_ROOT}/CHANGELOG.md"

BUMP_TYPE=""
EXPLICIT_VERSION=""
PRINT_NEXT_BUMP=""
CREATE_TAG=false

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -b, --bump <patch|minor|major>      Bump version component (forbidden on 'main')
  -s, --set <X.Y.Z>                   Set explicit semantic version (forbidden on 'main')
      --print-next <patch|minor|major> Print next SemVer without modifying files or Git
  -t, --tag                           Create annotated git tag (vX.Y.Z) on 'main'
  -c, --current                       Show current version
  -h, --help                          Show this help message

Environment:
  RELEASE_ALLOW_NON_MAIN_TAG=true     Allow --tag outside 'main' (testing only)
  RELEASE_SKIP_FETCH_TAGS=true        Skip 'git fetch origin --tags' before CHANGELOG diff

Examples:
  $0 --bump patch
  $0 --print-next patch
  $0 --tag
EOF
    exit "${exit_code}"
}

get_current_version() {
    if [[ -f "${VERSION_FILE}" ]]; then
        tr -d '[:space:]' < "${VERSION_FILE}"
    else
        echo "0.0.0"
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
            if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                log_error "Missing or invalid value for $1. Expected: patch, minor, or major."
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            BUMP_TYPE="$2"
            shift 2
            ;;
        -s | --set)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                log_error "Missing or invalid value for $1. Expected: X.Y.Z"
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            EXPLICIT_VERSION="$2"
            shift 2
            ;;
        --print-next)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:0:1}" == "-" ]]; then
                log_error "Missing or invalid value for $1. Expected: patch, minor, or major."
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            PRINT_NEXT_BUMP="$2"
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

if [[ -n "${PRINT_NEXT_BUMP}" ]]; then
    CURRENT_VER="$(get_current_version)"
    validate_semver "${CURRENT_VER}"
    bump_semver "${CURRENT_VER}" "${PRINT_NEXT_BUMP}"
    exit "${EXIT_CODE_SUCCESS}"
fi

CURRENT_BRANCH=""
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
    CURRENT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2> /dev/null || echo "")"
fi

# Branch guards
if [[ -n "${BUMP_TYPE}" || -n "${EXPLICIT_VERSION}" ]] && [[ "${CURRENT_BRANCH}" == "main" ]]; then
    log_fatal "Version bumps (--bump / --set) are forbidden directly on 'main'. Bump on 'develop' and promote via PR."
fi

if [[ "${CREATE_TAG}" == true ]] && [[ "${CURRENT_BRANCH}" != "main" ]]; then
    if [[ "${RELEASE_ALLOW_NON_MAIN_TAG:-false}" == "true" ]]; then
        if [[ "${RELEASE_BREAK_GLASS_REASON:-}" == "" ]]; then
            log_fatal "RELEASE_ALLOW_NON_MAIN_TAG=true is locked down (P1-3). Set RELEASE_BREAK_GLASS_REASON='<ticket/reason>' for isolated test/emergency usage."
        fi
        log_warn "BREAK-GLASS: Creating tag outside 'main' (branch='${CURRENT_BRANCH}', reason='${RELEASE_BREAK_GLASS_REASON}')."
    else
        log_fatal "Release tags (--tag) may only be created on 'main' after merging the Release PR."
    fi
fi

CURRENT_VER="$(get_current_version)"
NEW_VER="${CURRENT_VER}"

if [[ -n "${EXPLICIT_VERSION}" ]]; then
    validate_semver "${EXPLICIT_VERSION}"
    NEW_VER="${EXPLICIT_VERSION}"
elif [[ -n "${BUMP_TYPE}" ]]; then
    NEW_VER="$(bump_semver "${CURRENT_VER}" "${BUMP_TYPE}")"
fi

if [[ "${NEW_VER}" != "${CURRENT_VER}" || ! -f "${VERSION_FILE}" ]]; then
    # Refuse to commit if unrelated staged changes exist in the git index
    if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree &> /dev/null; then
        unrelated_staged="$(git -C "${REPO_ROOT}" diff --cached --name-only | grep -Ev '^(VERSION|CHANGELOG\.md)$' || true)"
        if [[ -n "${unrelated_staged}" ]]; then
            log_fatal "Refusing release bump: unrelated staged changes exist in git index:\n${unrelated_staged}"
        fi
    fi

    log_info "Updating version: ${CURRENT_VER} -> ${NEW_VER}"
    echo "${NEW_VER}" > "${VERSION_FILE}"
    log_success "Updated ${VERSION_FILE} to ${NEW_VER}"

    # Update CHANGELOG.md from git commits since previous tag
    DATE_STR="$(date -u +'%Y-%m-%d')"
    if [[ ! -f "${CHANGELOG_FILE}" ]]; then
        cat << EOF > "${CHANGELOG_FILE}"
# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [${NEW_VER}] - ${DATE_STR}

### Added
- Initial Ubuntu LTS hardening release and verification.
EOF
    else
        python3 - "${REPO_ROOT}" "${CHANGELOG_FILE}" "${NEW_VER}" "${DATE_STR}" << 'PYEOF'
import re
import subprocess
import shutil
import sys

GIT_BIN = shutil.which("git") or "/usr/bin/git"

repo_root, cl_path, new_ver, date_str = sys.argv[1:5]

def get_commits_since_prev_tag(repo_dir, target_new_ver):
    import os

    skip_fetch = os.environ.get("RELEASE_SKIP_FETCH_TAGS", "").lower() == "true"
    if not skip_fetch:
        remote_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
            [GIT_BIN, "-C", repo_dir, "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
        )
        if remote_res.returncode == 0 and remote_res.stdout.strip():
            fetch_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
                [GIT_BIN, "-C", repo_dir, "fetch", "origin", "--tags", "--quiet"],
                capture_output=True,
                text=True,
            )
            if fetch_res.returncode != 0:
                err_msg = fetch_res.stderr.strip() or "unknown error"
                sys.stderr.write(f"[WARN] Could not fetch tags from origin ({err_msg}); using local tags.\n")

    semver_tag_re = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
    exclude_tag = f"v{target_new_ver}"
    prev_tag = ""

    tags_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [
            GIT_BIN,
            "-C",
            repo_dir,
            "-c",
            "versionsort.suffix=-",
            "tag",
            "-l",
            "v[0-9]*.[0-9]*.[0-9]*",
            "--sort=-v:refname",
        ],
        capture_output=True,
        text=True,
    )
    if tags_res.returncode == 0:
        for candidate in tags_res.stdout.splitlines():
            candidate = candidate.strip()
            if not candidate or candidate == exclude_tag:
                continue
            if not semver_tag_re.match(candidate):
                continue
            verify_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
                [GIT_BIN, "-C", repo_dir, "rev-parse", "--verify", f"{candidate}^{{commit}}"],
                capture_output=True,
                text=True,
            )
            if verify_res.returncode == 0:
                prev_tag = candidate
                break

    if not prev_tag:
        tag_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
            [GIT_BIN, "-C", repo_dir, "describe", "--tags", "--abbrev=0"],
            capture_output=True,
            text=True,
        )
        candidate = tag_res.stdout.strip() if tag_res.returncode == 0 else ""
        if candidate and candidate != exclude_tag:
            prev_tag = candidate

    rev_range = f"{prev_tag}..HEAD" if prev_tag else "HEAD"

    log_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
        [GIT_BIN, "-C", repo_dir, "log", "--no-merges", "--pretty=format:%s", rev_range],
        capture_output=True,
        text=True,
    )
    lines = [ln.strip() for ln in log_res.stdout.splitlines() if ln.strip()] if log_res.returncode == 0 else []
    if not lines:
        log_res = subprocess.run(  # noqa: S603  # justified: resolved git binary with fixed argv list, shell=False
            [GIT_BIN, "-C", repo_dir, "log", "--pretty=format:%s", rev_range],
            capture_output=True,
            text=True,
        )
        lines = [ln.strip() for ln in log_res.stdout.splitlines() if ln.strip()] if log_res.returncode == 0 else []
    return lines

groups = {
    "feat": [],
    "fix": [],
    "security": [],
    "docs": [],
    "chore": [],
    "other": [],
}

conv_re = re.compile(r"^(feat|fix|security|docs|chore)(?:\([^)]*\))?!?:\s*(.+)$", re.IGNORECASE)
for subject in get_commits_since_prev_tag(repo_root, new_ver):
    if subject.startswith(("chore(release):", "chore(matrix):")):
        continue
    m = conv_re.match(subject)
    if m:
        prefix = m.group(1).lower()
        groups[prefix].append(subject)
    else:
        groups["other"].append(subject)

section_titles = [
    ("feat", "### Features"),
    ("fix", "### Fixed"),
    ("security", "### Security"),
    ("docs", "### Documentation"),
    ("chore", "### Chore & Maintenance"),
    ("other", "### Other"),
]

body_parts = []
for key, title in section_titles:
    items = groups[key]
    if items:
        body_parts.append(title)
        for item in items:
            body_parts.append(f"- {item}")
        body_parts.append("")

if not body_parts:
    body_parts = ["### Summary", f"- Release version {new_ver}.", ""]

new_header = f"## [{new_ver}] - {date_str}"
new_body = "\n".join(body_parts)

with open(cl_path, "r", encoding="utf-8") as f:
    content = f.read()

if "## [Unreleased]" in content:
    pattern = r"(## \[Unreleased\][^\n]*\n)"
    updated = re.sub(pattern, lambda m: f"{m.group(1)}\n{new_header}\n\n{new_body}", content, count=1)
elif re.search(r"\n##\s+", content):
    pattern = r"(\n##\s+)"
    updated = re.sub(pattern, lambda m: f"\n{new_header}\n\n{new_body}{m.group(1)}", content, count=1)
else:
    updated = content.rstrip() + f"\n\n{new_header}\n\n{new_body}"

with open(cl_path, "w", encoding="utf-8") as f:
    f.write(updated)
PYEOF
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
        git -C "${REPO_ROOT}" tag -s "${TAG_NAME}" -m "Release ${TAG_NAME}"
        log_success "Created GPG-signed annotated Git tag: ${TAG_NAME}"
    fi
fi
