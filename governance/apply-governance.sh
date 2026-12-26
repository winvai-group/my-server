#!/bin/bash
# ==============================================================================
# governance/apply-governance.sh
# Purpose: Idempotently apply GitHub repository settings, security controls,
#          immutable releases, Actions permissions, Rulesets, and Environments
#          (release & staging) for a solo-maintainer public repository on the
#          GitHub Free plan.
# Safety:  DRY-RUN by default. Pass --apply to execute mutating gh api calls.
# ==============================================================================
set -Eeuo pipefail

APPLY=0
REMOVE_CLASSIC=0
OWNER="winvai-group"
REPO="my-server"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "${SCRIPT_DIR}/../.agents/scripts/lib/common.sh" ]]; then
    # shellcheck source=.agents/scripts/lib/common.sh
    source "${SCRIPT_DIR}/../.agents/scripts/lib/common.sh"
    resolve_gh_config_dir "${SCRIPT_DIR}/.."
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

if [[ ! "${OWNER}" =~ ^[A-Za-z0-9._-]+$ ]] || [[ ! "${REPO}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    printf 'ERROR: Invalid --owner (%s) or --repo (%s); allowed characters: [A-Za-z0-9._-].\n' "${OWNER}" "${REPO}" >&2
    exit 2
fi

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

run_api_json() {
    local method="$1"
    local endpoint="$2"
    local payload="$3"
    if [[ "${APPLY}" -eq 1 ]]; then
        printf '%s\n' "${payload}" | gh api -X "${method}" "${endpoint}" --input - > /dev/null
    else
        printf '[DRY-RUN] gh api -X %s %q --input - <<< %s\n' \
            "${method}" "${endpoint}" "$(printf '%s' "${payload}" | jq -c .)"
    fi
}

fetch_json_or_warn() {
    local endpoint="$1"
    shift || true
    local out=""
    local err=""
    local err_file=""
    local rc=0
    err_file="$(mktemp)"
    # shellcheck disable=SC2064
    trap "rm -f '${err_file}'" RETURN
    if out="$(gh api "$@" "${endpoint}" 2> "${err_file}")"; then
        printf '%s' "${out}"
        return 0
    else
        rc=$?
        err="$(cat "${err_file}" 2> /dev/null || true)"
        if [[ "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: gh api %s failed (rc=%s): %s\n' "${endpoint}" "${rc}" "${err}" >&2
            return "${rc}"
        fi
        printf 'WARN: [DRY-RUN] Unable to query %s (rc=%s); assuming create preview.\n' "${endpoint}" "${rc}" >&2
        return 1
    fi
}

run_api_optional_put() {
    local endpoint="$1"
    local label="$2"
    local ui_hint="$3"
    if [[ "${APPLY}" -eq 1 ]]; then
        local api_err=""
        if ! api_err="$(gh api -X PUT "${endpoint}" 2>&1 > /dev/null)"; then
            if grep -qE "HTTP (403|422)" <<< "${api_err}"; then
                printf 'WARN: %s returned 403/422; verify manually at %s.\n' "${label}" "${ui_hint}" >&2
            else
                printf 'ERROR: Failed to configure %s: %s\n' "${label}" "${api_err}" >&2
                exit 1
            fi
        fi
    else
        run_api -X PUT "${endpoint}"
    fi
}

apply_repo_settings() {
    printf '==> Configuring repository merge hygiene (delete_branch_on_merge, merge methods, auto-merge)\n'
    local payload
    payload="$(
        cat << 'JSONEOF'
{
  "delete_branch_on_merge": true,
  "allow_squash_merge": true,
  "allow_merge_commit": true,
  "allow_rebase_merge": false,
  "allow_auto_merge": true
}
JSONEOF
    )"
    run_api_json PATCH "repos/${OWNER}/${REPO}" "${payload}"
}

apply_security_controls() {
    printf '==> Enabling Dependabot vulnerability alerts & automated security fixes\n'
    run_api -X PUT "repos/${OWNER}/${REPO}/vulnerability-alerts" || {
        [[ "${APPLY}" -eq 0 ]] || exit 1
    }
    run_api -X PUT "repos/${OWNER}/${REPO}/automated-security-fixes" || {
        [[ "${APPLY}" -eq 0 ]] || exit 1
    }

    printf '==> Ensuring Secret Scanning & Push Protection (public repository)\n'
    local sec_payload
    sec_payload="$(
        cat << 'JSONEOF'
{
  "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" }
  }
}
JSONEOF
    )"
    if [[ "${APPLY}" -eq 1 ]]; then
        local sec_err=""
        if ! sec_err="$(printf '%s\n' "${sec_payload}" | gh api -X PATCH "repos/${OWNER}/${REPO}" --input - 2>&1 > /dev/null)"; then
            if grep -qE "HTTP (403|422)" <<< "${sec_err}"; then
                printf 'WARN: security_and_analysis PATCH returned 403/422; verify manually at Settings -> Code security.\n' >&2
            else
                printf 'ERROR: Failed to update security_and_analysis: %s\n' "${sec_err}" >&2
                exit 1
            fi
        fi
    else
        run_api_json PATCH "repos/${OWNER}/${REPO}" "${sec_payload}"
    fi

    printf '==> Enabling Private Vulnerability Reporting (public repository)\n'
    run_api_optional_put \
        "repos/${OWNER}/${REPO}/private-vulnerability-reporting" \
        "private-vulnerability-reporting" \
        "Settings -> Code security"

    printf '==> Enabling Immutable Releases (public repository)\n'
    run_api_optional_put \
        "repos/${OWNER}/${REPO}/immutable-releases" \
        "immutable-releases" \
        "Settings -> General -> Releases"
}

apply_actions_policies() {
    printf '==> Enforcing Actions SHA pinning, read-only default token, and selected allowlist\n'
    local perms_payload
    perms_payload="$(
        cat << 'JSONEOF'
{
  "enabled": true,
  "allowed_actions": "selected",
  "sha_pinning_required": true
}
JSONEOF
    )"
    local selected_payload
    selected_payload="$(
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
    local workflow_perms_payload
    workflow_perms_payload="$(
        cat << 'JSONEOF'
{
  "default_workflow_permissions": "read",
  "can_approve_pull_request_reviews": false
}
JSONEOF
    )"
    run_api_json PUT "repos/${OWNER}/${REPO}/actions/permissions" "${perms_payload}"
    run_api_json PUT "repos/${OWNER}/${REPO}/actions/permissions/selected-actions" "${selected_payload}"
    run_api_json PUT "repos/${OWNER}/${REPO}/actions/permissions/workflow" "${workflow_perms_payload}"
}

apply_ruleset() {
    local file="$1"
    local name
    name="$(jq -r '.name' "${file}")"
    local existing_id=""
    local rulesets_json=""
    if ! rulesets_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/rulesets" --paginate)"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        rulesets_json=""
    fi
    if [[ -n "${rulesets_json}" ]]; then
        existing_id="$(printf '%s' "${rulesets_json}" | jq -rs --arg name "${name}" 'add[]? | select(.name == $name) | .id' | head -n 1)"
    fi

    if [[ -n "${existing_id}" ]]; then
        printf '==> Updating existing ruleset "%s" (id=%s)\n' "${name}" "${existing_id}"
        run_api -X PUT "repos/${OWNER}/${REPO}/rulesets/${existing_id}" --input "${file}"
    else
        printf '==> Creating ruleset "%s"\n' "${name}"
        run_api -X POST "repos/${OWNER}/${REPO}/rulesets" --input "${file}"
    fi
}

warn_unexpected_env_policies() {
    local env_name="$1"
    shift
    local policies_json=""
    if ! policies_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies")"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        return 0
    fi
    local allowed_json
    allowed_json="$(printf '%s\n' "$@" | jq -R . | jq -s .)"
    local extras=""
    extras="$(printf '%s' "${policies_json}" | jq -r --argjson allowed "${allowed_json}" '
        .branch_policies[]? | "\(.type):\(.name)" as $key |
        select(($allowed | index($key)) == null) | "\($key) (id=\(.id))"
    ')"
    if [[ -n "${extras}" ]]; then
        while IFS= read -r extra; do
            [[ -n "${extra}" ]] && printf 'WARN: Unexpected deployment policy on "%s": %s\n' "${env_name}" "${extra}" >&2
        done <<< "${extras}"
    fi
}

ensure_env_policy() {
    local env_name="$1"
    local policy_name="$2"
    local policy_type="$3"
    local existing_policy=""
    local policies_json=""

    if ! policies_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies")"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        policies_json=""
    fi
    if [[ -n "${policies_json}" ]]; then
        existing_policy="$(printf '%s' "${policies_json}" | jq -r \
            --arg name "${policy_name}" \
            --arg type "${policy_type}" \
            '.branch_policies[]? | select(.name == $name and .type == $type) | .id' | head -n 1)"
    fi

    if [[ -n "${existing_policy}" ]]; then
        printf '==> Deployment policy "%s" (%s) already exists on "%s" (id=%s)\n' \
            "${policy_name}" "${policy_type}" "${env_name}" "${existing_policy}"
    else
        local payload
        payload="$(jq -nc --arg name "${policy_name}" --arg type "${policy_type}" '{name: $name, type: $type}')"
        printf '==> Adding deployment policy "%s" (%s) to "%s"\n' \
            "${policy_name}" "${policy_type}" "${env_name}"
        run_api_json POST "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies" "${payload}"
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
    ensure_env_policy "${env_name}" "${policy_name}" "${policy_type}"
    warn_unexpected_env_policies "${env_name}" "${policy_type}:${policy_name}"
}

apply_staging_environment() {
    local env_name="staging"
    local env_file="${SCRIPT_DIR}/environment-staging.json"

    printf '==> Ensuring GitHub Environment "%s" (required reviewer, develop/main branch policies)\n' "${env_name}"
    run_api -X PUT "repos/${OWNER}/${REPO}/environments/${env_name}" --input "${env_file}"
    ensure_env_policy "${env_name}" "develop" "branch"
    ensure_env_policy "${env_name}" "main" "branch"
    warn_unexpected_env_policies "${env_name}" "branch:develop" "branch:main"
}

printf 'Target repository: %s/%s (mode: %s)\n' "${OWNER}" "${REPO}" "$([[ "${APPLY}" -eq 1 ]] && echo "APPLY" || echo "DRY-RUN")"

apply_repo_settings
apply_security_controls
apply_actions_policies
apply_ruleset "${SCRIPT_DIR}/ruleset-tags.json"
apply_ruleset "${SCRIPT_DIR}/ruleset-develop.json"
apply_ruleset "${SCRIPT_DIR}/ruleset-main.json"
apply_release_environment
apply_staging_environment

if [[ "${REMOVE_CLASSIC}" -eq 1 ]]; then
    if [[ "${APPLY}" -eq 0 ]]; then
        printf '[DRY-RUN] Would verify active rulesets (protect-develop, protect-main) and remove redundant classic branch protection on develop/main.\n'
    else
        active_rulesets_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/rulesets" --paginate)"
        for req_rs in protect-develop protect-main; do
            rs_state="$(printf '%s' "${active_rulesets_json}" | jq -rs --arg name "${req_rs}" 'add[]? | select(.name == $name) | .enforcement' | head -n 1)"
            if [[ "${rs_state}" != "active" ]]; then
                printf 'ERROR: Refusing to remove classic branch protection: ruleset "%s" is not active (state: %s).\n' "${req_rs}" "${rs_state:-missing}" >&2
                exit 1
            fi
        done
        for branch in develop main; do
            if gh api "repos/${OWNER}/${REPO}/branches/${branch}/protection" > /dev/null 2>&1; then
                printf '==> Removing redundant classic branch protection on "%s"\n' "${branch}"
                run_api -X DELETE "repos/${OWNER}/${REPO}/branches/${branch}/protection"
            else
                printf '==> Classic branch protection already absent on "%s"\n' "${branch}"
            fi
        done
    fi
fi

printf 'Done.\n'
