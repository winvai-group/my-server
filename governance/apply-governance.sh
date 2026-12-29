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
PRUNE_ENV_POLICIES=0
MODE="solo"
REVIEWER_IDS=""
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
Usage: ${0##*/} [--apply] [--mode solo|team] [--reviewer-ids ID1,ID2] [--prune-env-policies] [--remove-classic-protection] [--owner OWNER] [--repo REPO]

Options:
  --apply                       Execute mutating API calls (default: dry-run preview)
  --mode <solo|team>            Governance profile (default: solo)
  --reviewer-ids <id1,id2,...>  Comma-separated distinct numeric reviewer User IDs (required >= 2 for --mode team; optional single ID for --mode solo)
  --prune-env-policies          Delete unexpected deployment branch/tag policies on release/staging (default: fail closed under --apply)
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
        --mode)
            [[ $# -ge 2 ]] || usage 2
            MODE="$2"
            shift 2
            ;;
        --reviewer-ids)
            [[ $# -ge 2 ]] || usage 2
            REVIEWER_IDS="$2"
            shift 2
            ;;
        --prune-env-policies)
            PRUNE_ENV_POLICIES=1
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

if [[ "${MODE}" != "solo" && "${MODE}" != "team" ]]; then
    printf 'ERROR: Invalid --mode (%s); expected solo or team.\n' "${MODE}" >&2
    exit 2
fi

SOLO_REVIEWER_JSON=""
if [[ "${MODE}" == "solo" && -n "${REVIEWER_IDS}" ]]; then
    SOLO_REVIEWER_JSON="$(
        printf '%s' "${REVIEWER_IDS}" | jq -R -c '
            split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0)) |
            if any(test("^[0-9]+$") | not) then error("non-numeric reviewer ID") else . end |
            if length != 1 then error("solo mode accepts exactly 1 reviewer ID") else . end |
            map({type: "User", id: (tonumber)})
        ' 2>&1
    )" || {
        printf 'ERROR: Invalid --reviewer-ids for --mode solo: %s (expected exactly 1 numeric User ID).\n' "${REVIEWER_IDS}" >&2
        exit 2
    }
fi

TEAM_REVIEWERS_JSON="[]"
if [[ "${MODE}" == "team" ]]; then
    if [[ -z "${REVIEWER_IDS}" ]]; then
        printf 'ERROR: --mode team requires --reviewer-ids with at least 2 distinct numeric User IDs.\n' >&2
        exit 2
    fi
    TEAM_REVIEWERS_JSON="$(
        printf '%s' "${REVIEWER_IDS}" | jq -R -c '
            split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0)) |
            if any(test("^[0-9]+$") | not) then error("non-numeric reviewer ID") else . end |
            if (length < 2) or ((unique | length) != length) then error("need >= 2 distinct reviewer IDs") else . end |
            map({type: "User", id: (tonumber)})
        ' 2>&1
    )" || {
        printf 'ERROR: Invalid --reviewer-ids for --mode team: %s (must be >= 2 distinct numeric User IDs).\n' "${REVIEWER_IDS}" >&2
        exit 2
    }
fi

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
    if out="$(gh api "$@" "${endpoint}" 2> "${err_file}")"; then
        rm -f "${err_file}"
        printf '%s' "${out}"
        return 0
    else
        rc=$?
        err="$(cat "${err_file}" 2> /dev/null || true)"
        rm -f "${err_file}"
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

verify_secret_scanning_status() {
    printf '==> Verifying live Secret Scanning & Push Protection status\n'
    local repo_json=""
    if ! repo_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}")"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        return 0
    fi
    local ss_status pp_status npp_status vc_status
    ss_status="$(printf '%s' "${repo_json}" | jq -r '.security_and_analysis.secret_scanning.status // "unknown"')"
    pp_status="$(printf '%s' "${repo_json}" | jq -r '.security_and_analysis.secret_scanning_push_protection.status // "unknown"')"
    npp_status="$(printf '%s' "${repo_json}" | jq -r '.security_and_analysis.secret_scanning_non_provider_patterns.status // "unavailable"')"
    vc_status="$(printf '%s' "${repo_json}" | jq -r '.security_and_analysis.secret_scanning_validity_checks.status // "unavailable"')"
    if [[ "${ss_status}" != "enabled" ]]; then
        printf 'ERROR: secret_scanning status is "%s" (expected "enabled").\n' "${ss_status}" >&2
        exit 1
    fi
    if [[ "${pp_status}" != "enabled" ]]; then
        printf 'ERROR: secret_scanning_push_protection status is "%s" (expected "enabled").\n' "${pp_status}" >&2
        exit 1
    fi
    if [[ "${npp_status}" != "enabled" || "${vc_status}" != "enabled" ]]; then
        printf '[INFO] Paid Secret Protection sub-features unavailable on personal GitHub Free (non_provider_patterns=%s, validity_checks=%s).\n' \
            "${npp_status}" "${vc_status}"
    fi
}

verify_release_environment() {
    printf '==> Verifying GitHub Environment "release" wait_timer & custom branch policy\n'
    local env_json=""
    if ! env_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/environments/release")"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        return 0
    fi
    local expected_timer wt custom_pol
    expected_timer="$(jq -r '.wait_timer' "${SCRIPT_DIR}/environment-release.json")"
    wt="$(printf '%s' "${env_json}" | jq -r '(.wait_timer // ([.protection_rules[]? | select(.type == "wait_timer") | .wait_timer][0]) // 0)')"
    custom_pol="$(printf '%s' "${env_json}" | jq -r '.deployment_branch_policy.custom_branch_policies // false')"
    if [[ "${wt}" != "${expected_timer}" ]]; then
        if [[ "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: Environment "release" wait_timer is %s (expected %s).\n' "${wt}" "${expected_timer}" >&2
            exit 1
        fi
        printf 'WARN: [DRY-RUN] Live environment "release" wait_timer is %s (target file specifies %s; run --apply to update).\n' \
            "${wt}" "${expected_timer}" >&2
    fi
    if [[ "${custom_pol}" != "true" ]]; then
        printf 'ERROR: Environment "release" custom_branch_policies is %s (expected true).\n' "${custom_pol}" >&2
        exit 1
    fi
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

verify_repo_security_toggles() {
    printf '==> Verifying live Private Vulnerability Reporting & Immutable Releases status\n'
    local pvr_json=""
    if pvr_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/private-vulnerability-reporting")"; then
        local pvr_enabled
        pvr_enabled="$(printf '%s' "${pvr_json}" | jq -r '.enabled // false')"
        if [[ "${pvr_enabled}" != "true" ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: private-vulnerability-reporting is not enabled (enabled=%s).\n' "${pvr_enabled}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] private-vulnerability-reporting is disabled (run --apply to enable).\n' >&2
        fi
    elif [[ "${APPLY}" -eq 1 ]]; then
        exit 1
    fi

    local imm_json=""
    local imm_err=""
    local imm_rc=0
    imm_err="$(mktemp)"
    if imm_json="$(gh api "repos/${OWNER}/${REPO}/immutable-releases" 2> "${imm_err}")"; then
        rm -f "${imm_err}"
        local imm_enabled
        imm_enabled="$(printf '%s' "${imm_json}" | jq -r '.enabled // false')"
        if [[ "${imm_enabled}" != "true" ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: immutable-releases is not enabled (enabled=%s).\n' "${imm_enabled}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] immutable-releases is disabled (run --apply to enable).\n' >&2
        fi
    else
        imm_rc=$?
        local imm_msg
        imm_msg="$(cat "${imm_err}" 2> /dev/null || true)"
        rm -f "${imm_err}"
        if [[ "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: immutable-releases check failed (rc=%s): %s\n' "${imm_rc}" "${imm_msg}" >&2
            exit 1
        fi
        printf 'WARN: [DRY-RUN] immutable-releases not enabled or unreadable (rc=%s).\n' "${imm_rc}" >&2
    fi
}

verify_actions_policies() {
    printf '==> Verifying live Actions permissions & SHA-pinning policy\n'
    local perms_json="" wf_json="" sel_json=""
    if perms_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/actions/permissions")"; then
        local a_enabled a_allowed a_sha_pin
        a_enabled="$(printf '%s' "${perms_json}" | jq -r '.enabled // false')"
        a_allowed="$(printf '%s' "${perms_json}" | jq -r '.allowed_actions // "unknown"')"
        a_sha_pin="$(printf '%s' "${perms_json}" | jq -r '.sha_pinning_required // false')"
        if [[ "${a_enabled}" != "true" || "${a_allowed}" != "selected" || "${a_sha_pin}" != "true" ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: Actions permissions drift (enabled=%s, allowed_actions=%s, sha_pinning_required=%s).\n' \
                    "${a_enabled}" "${a_allowed}" "${a_sha_pin}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] Actions permissions differ from target (enabled=%s, allowed_actions=%s, sha_pinning_required=%s).\n' \
                "${a_enabled}" "${a_allowed}" "${a_sha_pin}" >&2
        fi
    elif [[ "${APPLY}" -eq 1 ]]; then
        exit 1
    fi

    if wf_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/actions/permissions/workflow")"; then
        local def_perm can_approve
        def_perm="$(printf '%s' "${wf_json}" | jq -r '.default_workflow_permissions // "unknown"')"
        can_approve="$(printf '%s' "${wf_json}" | jq -r 'if .can_approve_pull_request_reviews == null then "unknown" else (.can_approve_pull_request_reviews | tostring) end')"
        if [[ "${def_perm}" != "read" || "${can_approve}" != "false" ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: Actions workflow permissions drift (default=%s, can_approve_pr=%s).\n' "${def_perm}" "${can_approve}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] Actions workflow permissions differ (default=%s, can_approve_pr=%s).\n' "${def_perm}" "${can_approve}" >&2
        fi
    elif [[ "${APPLY}" -eq 1 ]]; then
        exit 1
    fi

    if sel_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/actions/permissions/selected-actions")"; then
        local gh_allowed ver_allowed has_star
        gh_allowed="$(printf '%s' "${sel_json}" | jq -r '.github_owned_allowed // false')"
        ver_allowed="$(printf '%s' "${sel_json}" | jq -r 'if .verified_allowed == null then "unknown" else (.verified_allowed | tostring) end')"
        has_star="$(printf '%s' "${sel_json}" | jq -r '[.patterns_allowed[]? | select(. == "*" or . == "*/*")] | length')"
        if [[ "${gh_allowed}" != "true" || "${ver_allowed}" != "false" || "${has_star}" -gt 0 ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: Selected actions allowlist drift (github_owned=%s, verified=%s, wildcards=%s).\n' \
                    "${gh_allowed}" "${ver_allowed}" "${has_star}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] Selected actions allowlist differs (github_owned=%s, verified=%s, wildcards=%s).\n' \
                "${gh_allowed}" "${ver_allowed}" "${has_star}" >&2
        fi
    elif [[ "${APPLY}" -eq 1 ]]; then
        exit 1
    fi
}

verify_staging_environment() {
    printf '==> Verifying GitHub Environment "staging" reviewers, prevent_self_review & branch policy\n'
    local env_json=""
    if ! env_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/environments/staging")"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        return 0
    fi
    local custom_pol prevent_self rev_count
    custom_pol="$(printf '%s' "${env_json}" | jq -r '.deployment_branch_policy.custom_branch_policies // false')"
    prevent_self="$(printf '%s' "${env_json}" | jq -r '([.protection_rules[]? | select(.type == "required_reviewers") | .prevent_self_review][0]) // false')"
    rev_count="$(printf '%s' "${env_json}" | jq -r '([.protection_rules[]? | select(.type == "required_reviewers") | (.reviewers | length)][0]) // 0')"
    local expected_prevent="false"
    local min_reviewers=1
    if [[ "${MODE}" == "team" ]]; then
        expected_prevent="true"
        min_reviewers=2
    fi
    if [[ "${custom_pol}" != "true" || "${prevent_self}" != "${expected_prevent}" || "${rev_count}" -lt "${min_reviewers}" ]]; then
        if [[ "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: Environment "staging" drift (custom_branch_policies=%s, prevent_self_review=%s expected %s, reviewers=%s min %s).\n' \
                "${custom_pol}" "${prevent_self}" "${expected_prevent}" "${rev_count}" "${min_reviewers}" >&2
            exit 1
        fi
        printf 'WARN: [DRY-RUN] Environment "staging" differs (custom_branch_policies=%s, prevent_self_review=%s expected %s, reviewers=%s min %s).\n' \
            "${custom_pol}" "${prevent_self}" "${expected_prevent}" "${rev_count}" "${min_reviewers}" >&2
    fi
}

verify_rulesets_active() {
    printf '==> Verifying active status for protect-release-tags, protect-develop, protect-main\n'
    local rs_json=""
    if ! rs_json="$(fetch_json_or_warn "repos/${OWNER}/${REPO}/rulesets" --paginate)"; then
        [[ "${APPLY}" -eq 0 ]] || exit 1
        return 0
    fi
    for req_rs in protect-release-tags protect-develop protect-main; do
        local rs_state
        rs_state="$(printf '%s' "${rs_json}" | jq -rs --arg name "${req_rs}" 'add[]? | select(.name == $name) | .enforcement' | head -n 1)"
        if [[ "${rs_state}" != "active" ]]; then
            if [[ "${APPLY}" -eq 1 ]]; then
                printf 'ERROR: Ruleset "%s" is not active (state=%s).\n' "${req_rs}" "${rs_state:-missing}" >&2
                exit 1
            fi
            printf 'WARN: [DRY-RUN] Ruleset "%s" is not active (state=%s).\n' "${req_rs}" "${rs_state:-missing}" >&2
        fi
    done
}

check_unexpected_env_policies() {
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
        select(($allowed | index($key)) == null) | "\(.id)|\($key)"
    ')"
    if [[ -n "${extras}" ]]; then
        local found_extra=0
        while IFS='|' read -r pol_id pol_key; do
            [[ -z "${pol_id}" ]] && continue
            found_extra=1
            if [[ "${PRUNE_ENV_POLICIES}" -eq 1 ]]; then
                printf '==> Pruning unexpected deployment policy on "%s": %s (id=%s)\n' "${env_name}" "${pol_key}" "${pol_id}"
                run_api -X DELETE "repos/${OWNER}/${REPO}/environments/${env_name}/deployment-branch-policies/${pol_id}"
            else
                printf 'WARN: Unexpected deployment policy on "%s": %s (id=%s)\n' "${env_name}" "${pol_key}" "${pol_id}" >&2
            fi
        done <<< "${extras}"
        if [[ "${found_extra}" -eq 1 && "${PRUNE_ENV_POLICIES}" -eq 0 && "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: Refusing unexpected deployment policies on "%s" (re-run with --prune-env-policies to remove).\n' "${env_name}" >&2
            exit 1
        fi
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

    printf '==> Ensuring GitHub Environment "%s" (15-min wait_timer, custom tag policy)\n' "${env_name}"
    run_api -X PUT "repos/${OWNER}/${REPO}/environments/${env_name}" --input "${env_file}"
    ensure_env_policy "${env_name}" "${policy_name}" "${policy_type}"
    check_unexpected_env_policies "${env_name}" "${policy_type}:${policy_name}"
}

apply_staging_environment() {
    local env_name="staging"
    local env_file="${SCRIPT_DIR}/environment-staging.json"
    if [[ "${MODE}" == "team" ]]; then
        env_file="${SCRIPT_DIR}/environment-staging.team.json"
        local team_payload
        team_payload="$(jq --argjson revs "${TEAM_REVIEWERS_JSON}" '.reviewers = $revs' "${env_file}")"
        printf '==> Ensuring GitHub Environment "%s" (team mode: prevent_self_review=true, %s reviewers)\n' \
            "${env_name}" "$(printf '%s' "${TEAM_REVIEWERS_JSON}" | jq 'length')"
        run_api_json PUT "repos/${OWNER}/${REPO}/environments/${env_name}" "${team_payload}"
    elif [[ -n "${SOLO_REVIEWER_JSON}" ]]; then
        local solo_payload
        solo_payload="$(jq --argjson revs "${SOLO_REVIEWER_JSON}" '.reviewers = $revs' "${env_file}")"
        printf '==> Ensuring GitHub Environment "%s" (solo mode: explicit reviewer ID)\n' "${env_name}"
        run_api_json PUT "repos/${OWNER}/${REPO}/environments/${env_name}" "${solo_payload}"
    elif [[ "${OWNER}" != "winvai-group" ]]; then
        local owner_id=""
        if owner_id="$(gh api "users/${OWNER}" --jq '.id // empty' 2> /dev/null)" && [[ "${owner_id}" =~ ^[0-9]+$ ]]; then
            local dyn_revs
            dyn_revs="$(jq -nc --argjson id "${owner_id}" '[{type: "User", id: $id}]')"
            local dyn_payload
            dyn_payload="$(jq --argjson revs "${dyn_revs}" '.reviewers = $revs' "${env_file}")"
            printf '==> Ensuring GitHub Environment "%s" (solo mode: resolved owner %s id=%s)\n' "${env_name}" "${OWNER}" "${owner_id}"
            run_api_json PUT "repos/${OWNER}/${REPO}/environments/${env_name}" "${dyn_payload}"
        elif [[ "${APPLY}" -eq 1 ]]; then
            printf 'ERROR: Unable to resolve numeric user ID for --owner %s; pass --reviewer-ids <id>.\n' "${OWNER}" >&2
            exit 1
        else
            printf 'WARN: [DRY-RUN] Unable to resolve numeric user ID for --owner %s; previewing template.\n' "${OWNER}" >&2
            run_api -X PUT "repos/${OWNER}/${REPO}/environments/${env_name}" --input "${env_file}"
        fi
    else
        printf '==> Ensuring GitHub Environment "%s" (required reviewer, develop/main branch policies)\n' "${env_name}"
        run_api -X PUT "repos/${OWNER}/${REPO}/environments/${env_name}" --input "${env_file}"
    fi
    ensure_env_policy "${env_name}" "develop" "branch"
    ensure_env_policy "${env_name}" "main" "branch"
    check_unexpected_env_policies "${env_name}" "branch:develop" "branch:main"
}

DEVELOP_RULESET="${SCRIPT_DIR}/ruleset-develop.json"
MAIN_RULESET="${SCRIPT_DIR}/ruleset-main.json"
if [[ "${MODE}" == "team" ]]; then
    DEVELOP_RULESET="${SCRIPT_DIR}/ruleset-develop.team.json"
    MAIN_RULESET="${SCRIPT_DIR}/ruleset-main.team.json"
fi

printf 'Target repository: %s/%s (action: %s, profile: %s)\n' "${OWNER}" "${REPO}" "$([[ "${APPLY}" -eq 1 ]] && echo "APPLY" || echo "DRY-RUN")" "${MODE}"

apply_repo_settings
apply_security_controls
verify_secret_scanning_status
verify_repo_security_toggles
apply_actions_policies
verify_actions_policies
apply_ruleset "${SCRIPT_DIR}/ruleset-tags.json"
apply_ruleset "${DEVELOP_RULESET}"
apply_ruleset "${MAIN_RULESET}"
verify_rulesets_active
apply_release_environment
verify_release_environment
apply_staging_environment
verify_staging_environment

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
