#!/bin/bash
# ==============================================================================
# governance/apply-governance.sh
# Purpose: Idempotently apply GitHub Repository Rulesets, Release Environment
#          (with v* tag policy), and Actions security policies for a solo-
#          maintainer public repository on the GitHub Free plan.
# Safety:  DRY-RUN by default. Pass --apply to execute mutating gh api calls.
# ==============================================================================
set -Eeuo pipefail

APPLY=0
REMOVE_CLASSIC=0
OWNER="winvai-group"
REPO="my-server"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${GH_CONFIG_DIR:-}" && -z "${GH_TOKEN:-}" && -d "${HOME}/.config/gh-profiles/my-server" ]]; then
    export GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server"
fi

usage() {
    cat >&2 << EOF
Usage: ${0##*/} [--apply] [--remove-classic-protection] [--owner OWNER] [--repo REPO]

Options:
  --apply                       Execute mutating API calls (default: dry-run preview)
  --remove-classic-protection   Remove redundant classic branch protection on main/develop
                                after confirming rulesets are active
  --owner OWNER                 GitHub user or org login (default: ${OWNER})
  --repo REPO                   GitHub repository name (default: ${REPO})
  -h, --help                    Show this help message
EOF
    exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply)
            APPLY=1
            shift
            ;;
        --remove-classic-protection)
            REMOVE_CLASSIC=1
            shift
            ;;
        --owner)
            [[ $# -ge 2 ]] || usage 2
            OWNER="$2"
            shift 2
            ;;
        --repo)
            [[ $# -ge 2 ]] || usage 2
            REPO="$2"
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

for cmd in gh jq; do
    if ! command -v "${cmd}" > /dev/null 2>&1; then
        printf 'ERROR: Required command not found: %s\n' "${cmd}" >&2
        exit 1
    fi
done

run_api() {
    if [[ "${APPLY}" -eq 1 ]]; then
        gh api "$@"
    else
        printf '[DRY-RUN] gh api'
        printf ' %q' "$@"
        printf '\n'
    fi
}

apply_ruleset() {
    local file="$1"
    local name
    name="$(jq -r '.name' "${file}")"
    local existing_id=""
    existing_id="$(gh api "repos/${OWNER}/${REPO}/rulesets" --jq ".[] | select(.name == \"${name}\") | .id" 2> /dev/null | head -n 1 || true)"

    if [[ -n "${existing_id}" ]]; then
        printf '==> Updating existing ruleset "%s" (id=%s)\n' "${name}" "${existing_id}"
        run_api -X PUT "repos/${OWNER}/${REPO}/rulesets/${existing_id}" --input "${file}"
    else
        printf '==> Creating ruleset "%s"\n' "${name}"
        run_api -X POST "repos/${OWNER}/${REPO}/rulesets" --input "${file}"
    fi
}

apply_release_environment() {
    local env_name="release"
    local env_file="${SCRIPT_DIR}/environment-release.json"
    local policy_file="${SCRIPT_DIR}/deployment-policy-release-tags.json"
    local policy_name
    local policy_type
    policy_name="$(jq -r '.name' "${policy_file}")"
    policy_type="$(jq -r '.type' "${policy_file}")"

    printf '==> Ensuring GitHub Environment "%s" (audit-only, custom tag policy)\n' "${env_name}"
    run_api -X PUT "repos/${OWNER}/${REPO}/environments/${env_name}" --input "${env_file}"

    local existing_policy=""
    existing_policy="$(gh api "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies" \
        --jq ".branch_policies[]? | select(.name == \"${policy_name}\" and .type == \"${policy_type}\") | .id" 2> /dev/null | head -n 1 || true)"

    if [[ -n "${existing_policy}" ]]; then
        printf '==> Deployment policy "%s" (%s) already exists on "%s" (id=%s)\n' \
            "${policy_name}" "${policy_type}" "${env_name}" "${existing_policy}"
    else
        printf '==> Adding deployment policy "%s" (%s) to "%s"\n' \
            "${policy_name}" "${policy_type}" "${env_name}"
        run_api -X POST "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies" --input "${policy_file}"
    fi
}

printf 'Target repository: %s/%s (mode: %s)\n' "${OWNER}" "${REPO}" "$([[ "${APPLY}" -eq 1 ]] && echo "APPLY" || echo "DRY-RUN")"

printf '==> Enforcing Actions SHA pinning and selected allowlist\n'
ACTIONS_PERMS_PAYLOAD="$(
    cat << 'JSONEOF'
{
  "enabled": true,
  "allowed_actions": "selected",
  "sha_pinning_required": true
}
JSONEOF
)"
ACTIONS_SELECTED_PAYLOAD="$(
    cat << 'JSONEOF'
{
  "github_owned_allowed": true,
  "verified_allowed": false,
  "patterns_allowed": [
    "anchore/sbom-action@*",
    "aquasecurity/setup-trivy@*",
    "aquasecurity/trivy-action@*",
    "gitleaks/gitleaks-action@*",
    "softprops/action-gh-release@*"
  ]
}
JSONEOF
)"

if [[ "${APPLY}" -eq 1 ]]; then
    printf '%s\n' "${ACTIONS_PERMS_PAYLOAD}" | gh api -X PUT "repos/${OWNER}/${REPO}/actions/permissions" --input -
    printf '%s\n' "${ACTIONS_SELECTED_PAYLOAD}" | gh api -X PUT "repos/${OWNER}/${REPO}/actions/permissions/selected-actions" --input -
else
    printf '[DRY-RUN] gh api -X PUT repos/%s/%s/actions/permissions --input - <<< %s\n' "${OWNER}" "${REPO}" "$(printf '%s' "${ACTIONS_PERMS_PAYLOAD}" | jq -c .)"
    printf '[DRY-RUN] gh api -X PUT repos/%s/%s/actions/permissions/selected-actions --input - <<< %s\n' "${OWNER}" "${REPO}" "$(printf '%s' "${ACTIONS_SELECTED_PAYLOAD}" | jq -c .)"
fi

apply_ruleset "${SCRIPT_DIR}/ruleset-tags.json"
apply_ruleset "${SCRIPT_DIR}/ruleset-develop.json"
apply_ruleset "${SCRIPT_DIR}/ruleset-main.json"
apply_release_environment

if [[ "${REMOVE_CLASSIC}" -eq 1 ]]; then
    for branch in develop main; do
        if gh api "repos/${OWNER}/${REPO}/branches/${branch}/protection" > /dev/null 2>&1; then
            printf '==> Removing redundant classic branch protection on "%s"\n' "${branch}"
            run_api -X DELETE "repos/${OWNER}/${REPO}/branches/${branch}/protection"
        else
            printf '==> Classic branch protection already absent on "%s"\n' "${branch}"
        fi
    done
fi

printf 'Done.\n'
