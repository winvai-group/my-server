#!/bin/bash
# ==============================================================================
# .agents/scripts/bootstrap-github.sh
# Purpose: Idempotently bootstrap GitHub 'staging' Environment secrets/vars
#          from a local git-ignored config or env vars. Repository Rulesets,
#          Environments, and security settings are managed by governance/apply-governance.sh.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
resolve_gh_config_dir "${REPO_ROOT}"
REPO_SLUG=""
ENV_NAME="staging"
CONF_FILE=""
DRY_RUN=false
SKIP_SECRETS=false
SKIP_PROTECTION=true
LEGACY_CLASSIC_PROTECTION=false
ALLOW_FREE_PLAN=false
STAGING_REVIEWER_ID="${STAGING_REVIEWER_ID:-}"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Automate GitHub Environment ('staging') creation, secret/variable upload, and
branch protection configuration using GitHub CLI ('gh').

Options:
  -r, --repo <owner/repo>     GitHub repository slug (auto-detected from origin)
  -e, --env <name>            GitHub Environment name (default: staging)
  -c, --config <path>         Local git-ignored server.conf to read staging values
  -n, --dry-run               Preview API and CLI actions without modifying GitHub
      --skip-secrets          Skip uploading environment secrets and variables
      --skip-protection       Skip applying legacy classic branch protection (default)
      --legacy-classic-protection  Deprecated: invoke legacy configure-branch-protection.sh instead of governance/apply-governance.sh
      --allow-free-plan       Explicitly pass --allow-free-plan to configure-branch-protection.sh (loud warn on HTTP 403)
      --reviewer-id <id>      Numeric GitHub user ID required to review 'staging' deployments
  -h, --help                  Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -r | --repo)
            REPO_SLUG="$2"
            shift 2
            ;;
        -e | --env)
            ENV_NAME="$2"
            shift 2
            ;;
        -c | --config)
            CONF_FILE="$2"
            shift 2
            ;;
        -n | --dry-run)
            DRY_RUN=true
            shift 1
            ;;
        --skip-secrets)
            SKIP_SECRETS=true
            shift 1
            ;;
        --skip-protection)
            SKIP_PROTECTION=true
            shift 1
            ;;
        --legacy-classic-protection)
            LEGACY_CLASSIC_PROTECTION=true
            SKIP_PROTECTION=false
            shift 1
            ;;
        --allow-free-plan)
            ALLOW_FREE_PLAN=true
            shift 1
            ;;
        --reviewer-id)
            if [[ $# -lt 2 || -z "${2:-}" || ! "${2}" =~ ^[0-9]+$ ]]; then
                log_error "--reviewer-id requires a numeric GitHub user ID."
                usage "${EXIT_CODE_INVALID_ARGS}"
            fi
            STAGING_REVIEWER_ID="$2"
            shift 2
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

resolve_repo_slug() {
    local origin_url=""
    if [[ -n "${REPO_SLUG}" ]]; then
        return 0
    fi

    origin_url="$(git -C "${REPO_ROOT}" config --get remote.origin.url 2> /dev/null || true)"
    if [[ -n "${origin_url}" ]]; then
        REPO_SLUG="$(echo "${origin_url}" | sed -E 's#(.*github\.com[:/])(.*)(\.git)?$#\2#' | sed 's/\.git$//')"
    fi
    if [[ -z "${REPO_SLUG}" ]]; then
        log_fatal "Unable to determine GitHub repository slug from 'remote.origin.url' (fail-closed). Pass --repo <owner/repo> explicitly."
    fi
}

expand_conf_path() {
    local raw_path="$1"
    raw_path="${raw_path//\$\{HOME\}/${HOME}}"
    raw_path="${raw_path//\$HOME/${HOME}}"
    raw_path="${raw_path/#\~/${HOME}}"
    echo "${raw_path}"
}

load_conf_defaults() {
    local conf_path="$1"
    if [[ ! -f "${conf_path}" ]]; then
        log_fatal "Configuration file not found: ${conf_path}"
    fi

    local conf_ssh_user=""
    local conf_initial_user=""
    local conf_ssh_port=""
    local conf_initial_port=""
    local conf_pubkey_file=""

    # Read operational keys safely via Python data-only parser (no shell execution,
    # preserves '#', quotes, spaces, and backslashes in passwords/values).
    local key val
    while IFS= read -r -d '' key && IFS= read -r -d '' val; do
        case "${key}" in
            SERVER_IP) STAGING_SERVER_IP="${STAGING_SERVER_IP:-${val}}" ;;
            SSH_PORT) conf_ssh_port="${val}" ;;
            INITIAL_SSH_PORT) conf_initial_port="${val}" ;;
            TARGET_SSH_PORT) STAGING_TARGET_SSH_PORT="${STAGING_TARGET_SSH_PORT:-${val}}" ;;
            SSH_USER) conf_ssh_user="${val}" ;;
            INITIAL_USER) conf_initial_user="${val}" ;;
            TARGET_ADMIN_USER) STAGING_TARGET_ADMIN_USER="${STAGING_TARGET_ADMIN_USER:-${val}}" ;;
            INITIAL_AUTH_METHOD) STAGING_INITIAL_AUTH_METHOD="${STAGING_INITIAL_AUTH_METHOD:-${val}}" ;;
            INITIAL_PRIVILEGE_ESCALATION) STAGING_PRIVILEGE_ESCALATION="${STAGING_PRIVILEGE_ESCALATION:-${val}}" ;;
            INITIAL_PASSWORD) STAGING_INITIAL_PASSWORD="${STAGING_INITIAL_PASSWORD:-${val}}" ;;
            SUDO_PASSWORD) STAGING_SUDO_PASSWORD="${STAGING_SUDO_PASSWORD:-${val}}" ;;
            INITIAL_SSH_KEY_PATH) STAGING_SSH_KEY_PATH="${STAGING_SSH_KEY_PATH:-${val}}" ;;
            TARGET_ADMIN_SSH_PUBKEY) STAGING_ADMIN_PUBKEY="${STAGING_ADMIN_PUBKEY:-${val}}" ;;
            TARGET_ADMIN_SSH_PUBKEY_FILE) conf_pubkey_file="${val}" ;;
            PRIMARY_DOMAIN) STAGING_PRIMARY_DOMAIN="${STAGING_PRIMARY_DOMAIN:-${val}}" ;;
            TARGET_HOSTNAME) STAGING_TARGET_HOSTNAME="${STAGING_TARGET_HOSTNAME:-${val}}" ;;
            NGINX_BACKEND_HOST) STAGING_NGINX_BACKEND_HOST="${STAGING_NGINX_BACKEND_HOST:-${val}}" ;;
            NGINX_BACKEND_PORT) STAGING_NGINX_BACKEND_PORT="${STAGING_NGINX_BACKEND_PORT:-${val}}" ;;
        esac
    done < <(
        python3 - "${conf_path}" << 'PYEOF'
import re
import sys

pat = re.compile(r"^\s*([A-Z_][A-Z0-9_]*)\s*=(.*)$")
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for raw in f:
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            continue
        key, rhs = m.group(1), m.group(2).lstrip()
        if rhs.startswith("'"):
            end = rhs.find("'", 1)
            val = rhs[1:end] if end != -1 else rhs[1:]
        elif rhs.startswith('"'):
            out = []
            i = 1
            while i < len(rhs):
                ch = rhs[i]
                if ch == "\\" and i + 1 < len(rhs):
                    out.append(rhs[i + 1])
                    i += 2
                elif ch == '"':
                    break
                else:
                    out.append(ch)
                    i += 1
            val = "".join(out)
        else:
            # Unquoted: strip trailing whitespace + inline comment only if preceded by whitespace
            val = re.split(r"\s+#", rhs, maxsplit=1)[0].rstrip()
        sys.stdout.buffer.write(key.encode("utf-8") + b"\0" + val.encode("utf-8") + b"\0")
PYEOF
    )

    if [[ -z "${STAGING_SSH_PORT:-}" ]]; then
        STAGING_SSH_PORT="${conf_ssh_port:-${conf_initial_port}}"
    fi
    if [[ -z "${STAGING_SSH_USER:-}" ]]; then
        STAGING_SSH_USER="${conf_ssh_user:-${conf_initial_user}}"
    fi
    if [[ -z "${STAGING_ADMIN_PUBKEY:-}" && -n "${conf_pubkey_file}" ]]; then
        conf_pubkey_file="$(expand_conf_path "${conf_pubkey_file}")"
        if [[ -f "${conf_pubkey_file}" ]]; then
            STAGING_ADMIN_PUBKEY="$(cat "${conf_pubkey_file}")"
        else
            log_warn "Admin SSH public key file not found at '${conf_pubkey_file}'."
        fi
    fi
}

check_gh_prerequisites() {
    if [[ "${DRY_RUN}" == true ]]; then
        return 0
    fi
    if ! command -v gh > /dev/null 2>&1; then
        log_fatal "GitHub CLI ('gh') is required. Install from https://cli.github.com/ and run 'gh auth login'."
    fi
    if ! gh auth status > /dev/null 2>&1; then
        log_fatal "GitHub CLI is not authenticated. Run 'gh auth login' first."
    fi
}

ensure_repository_settings() {
    local endpoint="repos/${REPO_SLUG}"
    log_info "Configuring repository merge hygiene (delete_branch_on_merge=true) on ${REPO_SLUG}..."
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh api -X PATCH \"${endpoint}\" -f delete_branch_on_merge=true -f allow_squash_merge=true -f allow_merge_commit=true"
        return 0
    fi
    gh api -X PATCH "${endpoint}" \
        -f delete_branch_on_merge=true \
        -f allow_squash_merge=true \
        -f allow_merge_commit=true > /dev/null
    log_success "Repository merge settings updated (auto-delete head branches enabled)."
}

ensure_environment() {
    local endpoint="repos/${REPO_SLUG}/environments/${ENV_NAME}"
    local payload=""
    if [[ -n "${STAGING_REVIEWER_ID}" ]]; then
        payload="$(
            cat << EOF
{
  "wait_timer": 0,
  "reviewers": [{"type": "User", "id": ${STAGING_REVIEWER_ID}}],
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
EOF
        )"
    else
        log_warn "No --reviewer-id / STAGING_REVIEWER_ID supplied for '${ENV_NAME}'; environment reviewers will not be enforced until configured."
        payload="$(
            cat << 'EOF'
{
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
EOF
        )"
    fi

    log_info "Ensuring GitHub Environment '${ENV_NAME}' exists on ${REPO_SLUG}..."
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh api -X PUT \"${endpoint}\" --input -"
        echo "${payload}"
        return 0
    fi
    echo "${payload}" | gh api -X PUT "${endpoint}" --input - > /dev/null
    log_success "Environment '${ENV_NAME}' is ready."
}

set_env_secret() {
    local name="$1"
    local value="$2"
    if [[ -z "${value}" ]]; then
        return 0
    fi
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh secret set \"${name}\" --repo \"${REPO_SLUG}\" --env \"${ENV_NAME}\" (value redacted)"
        return 0
    fi
    printf '%s' "${value}" | gh secret set "${name}" --repo "${REPO_SLUG}" --env "${ENV_NAME}"
}

set_env_variable() {
    local name="$1"
    local value="$2"
    if [[ -z "${value}" ]]; then
        return 0
    fi
    if [[ "${DRY_RUN}" == true ]]; then
        echo "[DRY-RUN] gh variable set \"${name}\" --repo \"${REPO_SLUG}\" --env \"${ENV_NAME}\" --body \"${value}\""
        return 0
    fi
    gh variable set "${name}" --repo "${REPO_SLUG}" --env "${ENV_NAME}" --body "${value}"
}

upload_staging_configuration() {
    if [[ "${SKIP_SECRETS}" == true ]]; then
        log_info "Skipping environment secret/variable upload (--skip-secrets)."
        return 0
    fi

    local server_ip="${STAGING_SERVER_IP:-}"
    local ssh_port="${STAGING_SSH_PORT:-}"
    local target_ssh_port="${STAGING_TARGET_SSH_PORT:-}"
    local ssh_user="${STAGING_SSH_USER:-}"
    local target_admin_user="${STAGING_TARGET_ADMIN_USER:-}"
    local auth_method="${STAGING_INITIAL_AUTH_METHOD:-}"
    local priv_esc="${STAGING_PRIVILEGE_ESCALATION:-}"
    local init_pass="${STAGING_INITIAL_PASSWORD:-}"
    local sudo_pass="${STAGING_SUDO_PASSWORD:-}"
    local key_path="${STAGING_SSH_KEY_PATH:-}"
    local priv_key="${STAGING_SSH_PRIVATE_KEY:-}"
    local known_hosts="${STAGING_SSH_KNOWN_HOSTS:-}"
    local admin_pubkey="${STAGING_ADMIN_PUBKEY:-}"
    local primary_domain="${STAGING_PRIMARY_DOMAIN:-}"
    local target_hostname="${STAGING_TARGET_HOSTNAME:-}"
    local backend_host="${STAGING_NGINX_BACKEND_HOST:-}"
    local backend_port="${STAGING_NGINX_BACKEND_PORT:-}"

    if [[ -z "${priv_key}" && -n "${key_path}" ]]; then
        key_path="$(expand_conf_path "${key_path}")"
        if [[ -f "${key_path}" ]]; then
            priv_key="$(cat "${key_path}")"
        else
            log_warn "SSH private key file not found at '${key_path}'."
        fi
    fi

    if [[ -z "${known_hosts}" && -n "${server_ip}" && "${DRY_RUN}" == false ]]; then
        log_warn "STAGING_SSH_KNOWN_HOSTS is not set; blind TOFU (ssh-keyscan / accept-new) is disabled (P1-6)."
        log_warn "Supply a verified pinned host-key line via STAGING_SSH_KNOWN_HOSTS before running staging-verify.yml."
    fi

    if [[ -z "${server_ip}" && -z "${priv_key}" && -z "${init_pass}" && -z "${ssh_user}" ]]; then
        log_warn "No staging host parameters provided via --config or environment variables."
        log_warn "Skipping secret upload; pass --config config/staging.conf or export STAGING_* variables."
        return 0
    fi

    log_info "Uploading secrets and variables to GitHub Environment '${ENV_NAME}'..."
    set_env_secret "STAGING_SERVER_IP" "${server_ip}"
    set_env_secret "STAGING_SSH_PORT" "${ssh_port}"
    set_env_secret "STAGING_TARGET_SSH_PORT" "${target_ssh_port}"
    set_env_secret "STAGING_SSH_USER" "${ssh_user}"
    set_env_secret "STAGING_TARGET_ADMIN_USER" "${target_admin_user}"
    set_env_secret "STAGING_INITIAL_PASSWORD" "${init_pass}"
    set_env_secret "STAGING_SUDO_PASSWORD" "${sudo_pass}"
    set_env_secret "STAGING_SSH_PRIVATE_KEY" "${priv_key}"
    set_env_secret "STAGING_SSH_KNOWN_HOSTS" "${known_hosts}"
    set_env_secret "STAGING_ADMIN_PUBKEY" "${admin_pubkey}"
    set_env_secret "STAGING_PRIMARY_DOMAIN" "${primary_domain}"
    set_env_secret "STAGING_TARGET_HOSTNAME" "${target_hostname}"
    set_env_variable "STAGING_INITIAL_AUTH_METHOD" "${auth_method}"
    set_env_variable "STAGING_PRIVILEGE_ESCALATION" "${priv_esc}"
    set_env_variable "STAGING_NGINX_BACKEND_HOST" "${backend_host}"
    set_env_variable "STAGING_NGINX_BACKEND_PORT" "${backend_port}"
    log_success "Environment '${ENV_NAME}' secrets/variables synchronized."
}

apply_branch_protection() {
    if [[ "${SKIP_PROTECTION}" == true || "${LEGACY_CLASSIC_PROTECTION}" == false ]]; then
        log_info "Skipping legacy classic branch protection (managed declaratively by governance/apply-governance.sh Rulesets)."
        return 0
    fi
    log_warn "DEPRECATED: --legacy-classic-protection invokes classic branch protection, which conflicts with active GitHub Rulesets."

    local args=(--repo "${REPO_SLUG}" --branch all)
    if [[ "${ALLOW_FREE_PLAN}" == true ]]; then
        log_warn "Operator explicitly passed --allow-free-plan; HTTP 403 branch-protection errors will warn loudly instead of failing."
        args+=(--allow-free-plan)
    fi
    if [[ "${DRY_RUN}" == true ]]; then
        args+=(--dry-run)
    fi
    "${SCRIPT_DIR}/configure-branch-protection.sh" "${args[@]}"
}

main() {
    resolve_repo_slug
    if [[ -n "${CONF_FILE}" ]]; then
        load_conf_defaults "${CONF_FILE}"
    fi
    check_gh_prerequisites
    ensure_repository_settings
    ensure_environment
    upload_staging_configuration
    apply_branch_protection
    log_success "GitHub bootstrap completed for ${REPO_SLUG}."
}

main "$@"
