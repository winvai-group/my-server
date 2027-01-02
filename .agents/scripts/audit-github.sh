#!/bin/bash
# ==============================================================================
# .agents/scripts/audit-github.sh
# Purpose: Audit repository readiness for publication on GitHub
#          (workflows, templates, licenses, community standards, git hygiene).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
VIOLATIONS=0

log_info "Auditing repository for GitHub publication readiness..."

# Allow override via --path for isolated contract testing
if [[ "${1:-}" == "--path" ]]; then
    if [[ $# -lt 2 || -z "${2:-}" || ! -d "${2}" ]]; then
        log_error "Missing or invalid directory for --path"
        exit "${EXIT_CODE_INVALID_ARGS}"
    fi
    REPO_ROOT="$(cd -- "${2}" && pwd)"
fi

REQUIRED_FILES=(
    "LICENSE"
    "CODE_OF_CONDUCT.md"
    "SECURITY.md"
    "CONTRIBUTING.md"
    ".editorconfig"
    ".gitattributes"
    ".gitignore"
    ".gitleaks.toml"
    ".yamllint.yml"
    ".pre-commit-config.yaml"
    "VERSION"
    "CHANGELOG.md"
    ".github/CODEOWNERS"
    ".github/dependabot.yml"
    ".github/workflows/ci.yml"
    ".github/workflows/codeql.yml"
    ".github/workflows/release.yml"
    ".github/workflows/upstream-pins-check.yml"
    ".github/actions/build-and-scan-sbom/action.yml"
    ".github/release-gpg-pubkey.asc"
    ".github/matrix-attestor-pubkey.asc"
    ".github/ISSUE_TEMPLATE/bug_report.yml"
    ".github/ISSUE_TEMPLATE/feature_request.yml"
    ".github/PULL_REQUEST_TEMPLATE.md"
    "governance/apply-governance.sh"
    "governance/ruleset-main.json"
    "governance/ruleset-develop.json"
    "governance/ruleset-tags.json"
    "governance/environment-release.json"
    "governance/deployment-policy-release-tags.json"
    "docs/adr/README.md"
)

for rel_path in "${REQUIRED_FILES[@]}"; do
    full_path="${REPO_ROOT}/${rel_path}"
    if [[ ! -s "${full_path}" ]]; then
        log_warn "Missing or empty required GitHub repository standard file: ${rel_path}"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

# Content checks (P2-6 + WP-3 Enterprise hardening)
# Avoid 'if ! cmd << EOF; then' for shfmt 3.8 / 3.15+ compatibility
content_rc=0
python3 - "${REPO_ROOT}" << 'PYEOF' || content_rc=$?
import json
import os
import re
import sys

root = sys.argv[1]
errors = []

def read_text(rel):
    with open(os.path.join(root, rel), "r", encoding="utf-8") as f:
        return f.read()

def strip_comments(text):
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            continue
        out.append(line.split(" #", 1)[0])
    return "\n".join(out)

sec_path = os.path.join(root, "SECURITY.md")
if os.path.isfile(sec_path):
    sec_txt = read_text("SECURITY.md")
    if not re.search(r"security/advisories|Private Vulnerability Reporting", sec_txt, re.IGNORECASE):
        errors.append("SECURITY.md lacks a concrete vulnerability disclosure channel.")

co_path = os.path.join(root, ".github/CODEOWNERS")
if os.path.isfile(co_path):
    co_txt = strip_comments(read_text(".github/CODEOWNERS"))
    if not re.search(r"^\S+.*\s+@[A-Za-z0-9_/-]+", co_txt, re.MULTILINE):
        errors.append(".github/CODEOWNERS does not define any uncommented owner handle.")

dep_path = os.path.join(root, ".github/dependabot.yml")
if os.path.isfile(dep_path):
    dep_txt = strip_comments(read_text(".github/dependabot.yml"))
    if not re.search(r'^\s*-\s*package-ecosystem:\s*["\']?github-actions["\']?', dep_txt, re.MULTILINE):
        errors.append(".github/dependabot.yml lacks uncommented package-ecosystem: github-actions.")

gl_path = os.path.join(root, ".gitleaks.toml")
if os.path.isfile(gl_path):
    gl_txt = strip_comments(read_text(".gitleaks.toml"))
    if not re.search(r"^\s*useDefault\s*=\s*true\b", gl_txt, re.MULTILINE):
        errors.append(".gitleaks.toml must enable useDefault = true.")
    for bad_pat in (r"\^id_\.\*", r"'\.\*'", r"'\*'"):
        if re.search(bad_pat, gl_txt):
            errors.append(f".gitleaks.toml contains overly broad path allowlist pattern ({bad_pat}).")

al_path = os.path.join(root, ".github/actionlint.yaml")
if os.path.isfile(al_path):
    al_txt = strip_comments(read_text(".github/actionlint.yaml"))
    labels = re.findall(r'^\s*-\s*["\']?([^"\'\s]+)["\']?', al_txt, re.MULTILINE)
    disallowed = [lbl for lbl in labels if lbl != "ubuntu-26.04"]
    if disallowed:
        errors.append(f".github/actionlint.yaml allows unexpected runner label(s): {', '.join(disallowed)}")

# Hardening checks across workflows AND composite actions
ALLOWED_RUNNERS = {
    "ubuntu-24.04", "ubuntu-22.04", "ubuntu-26.04", "ubuntu-latest",
    "ubuntu-22.04-arm", "ubuntu-24.04-arm", "ubuntu-26.04-arm", "ubuntu-slim",
}
SHA_REF_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}$")

wf_dir = os.path.join(root, ".github/workflows")
wf_files = sorted(
    os.path.join(".github/workflows", fn)
    for fn in os.listdir(wf_dir)
    if fn.endswith((".yml", ".yaml"))
) if os.path.isdir(wf_dir) else []

act_files = []
act_base = os.path.join(root, ".github/actions")
if os.path.isdir(act_base):
    for dp, _, fns in os.walk(act_base):
        for fn in sorted(fns):
            if fn in ("action.yml", "action.yaml"):
                act_files.append(os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))

discovered_job_names = set()

def expand_matrix_names(raw_name, job_body):
    if "${{" not in raw_name:
        return {raw_name}
    out = set()
    if "matrix.target" in raw_name:
        for t in re.findall(r"^\s*-\s*target:\s*([A-Za-z0-9._-]+)", job_body, re.MULTILINE):
            out.add(raw_name.replace("${{ matrix.target }}", t))
    if "matrix.language" in raw_name:
        lm = re.search(r"^\s*language:\s*\[([^\]]+)\]", job_body, re.MULTILINE)
        if lm:
            for item in [x.strip().strip("\"'") for x in lm.group(1).split(",") if x.strip()]:
                out.add(raw_name.replace("${{ matrix.language }}", item))
    return out or {raw_name}

for rel in wf_files + act_files:
    raw = read_text(rel)
    txt = strip_comments(raw)
    is_workflow = rel.startswith(".github/workflows/")

    if is_workflow:
        if not re.search(r"^permissions:\s*\{\s*\}\s*$", txt, re.MULTILINE):
            errors.append(f"{rel}: missing top-level 'permissions: {{}}'.")
        if re.search(r"^\s*(pull_request_target|workflow_run)\s*:", txt, re.MULTILINE):
            errors.append(f"{rel}: forbidden trigger (pull_request_target or workflow_run).")
        if re.search(r"^\s*self-hosted\b|\bself-hosted\b", txt, re.MULTILINE):
            errors.append(f"{rel}: self-hosted runners are prohibited on public repositories.")

    for uses_ref in re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", txt, re.MULTILINE):
        if uses_ref.startswith("./"):
            continue
        if not SHA_REF_RE.match(uses_ref):
            errors.append(f"{rel}: unpinned remote uses reference '{uses_ref}' (expected 40-char commit SHA).")

    # Check checkout persist-credentials: false
    for m in re.finditer(r"(?m)^(\s*)-\s*(?:name:.*\n\s*)?uses:\s*actions/checkout@[0-9a-f]{40}\b(.*?)(?=^\1-\s|\Z)", txt, re.DOTALL):
        step_body = m.group(2)
        if not re.search(r"persist-credentials:\s*false\b", step_body):
            errors.append(f"{rel}: actions/checkout missing 'persist-credentials: false'.")

    if is_workflow:
        top_conc_match = re.search(r"(?m)^concurrency:\n(.*?)(?=^[A-Za-z_-]+:|\Z)", txt, re.DOTALL)
        top_conc = top_conc_match.group(1) if top_conc_match else ""
        jobs_match = re.search(r"(?m)^jobs:\n(.*)$", txt, re.DOTALL)
        if jobs_match:
            jobs_txt = jobs_match.group(1)
            for jm in re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", jobs_txt, re.DOTALL):
                jid, jbody = jm.group(1), jm.group(2)
                nm = re.search(r"(?m)^    name:\s*(.+?)\s*$", jbody)
                if nm:
                    discovered_job_names.update(expand_matrix_names(nm.group(1).strip("\"'"), jbody))
                if not re.search(r"(?m)^    timeout-minutes:\s*[0-9]+", jbody):
                    errors.append(f"{rel}: job '{jid}' missing 'timeout-minutes'.")
                rm = re.search(r"(?m)^    runs-on:\s*([^\s#]+)", jbody)
                if rm:
                    runner = rm.group(1).strip("\"'")
                    if "${{" not in runner and not runner.startswith("[") and runner not in ALLOWED_RUNNERS:
                        errors.append(f"{rel}: job '{jid}' uses non-allowlisted runner '{runner}'.")
                if re.search(r"(?m)^    environment:", jbody):
                    job_conc_m = re.search(r"(?m)^    concurrency:\n(.*?)(?=^    [A-Za-z_-]+:|\Z)", jbody, re.DOTALL)
                    conc_txt = job_conc_m.group(1) if job_conc_m else top_conc
                    if not conc_txt or not re.search(r"cancel-in-progress:\s*false\b", conc_txt):
                        errors.append(f"{rel}: environment job '{jid}' must enforce 'cancel-in-progress: false'.")

# Ruleset <-> workflow job name parity
gov_dir = os.path.join(root, "governance")
if os.path.isdir(gov_dir):
    for fn in sorted(os.listdir(gov_dir)):
        if fn.startswith("ruleset-") and fn.endswith(".json"):
            with open(os.path.join(gov_dir, fn), "r", encoding="utf-8") as f:
                data = json.load(f)
            for rule in data.get("rules", []):
                if rule.get("type") == "required_status_checks":
                    for chk in rule.get("parameters", {}).get("required_status_checks", []):
                        ctx = chk.get("context", "")
                        if ctx and ctx not in discovered_job_names:
                            errors.append(f"governance/{fn}: required status check '{ctx}' does not match any workflow job name.")

if errors:
    for e in errors:
        sys.stderr.write(f"[WARN] {e}\n")
    sys.exit(len(errors))
PYEOF
if [[ "${content_rc}" -ne 0 ]]; then
    VIOLATIONS=$((VIOLATIONS + 1))
fi

if [[ -d "${REPO_ROOT}/docs/adr" ]]; then
    adr_count=0
    adr_count="$(find "${REPO_ROOT}/docs/adr" -maxdepth 1 -name '[0-9][0-9][0-9][0-9]-*.md' | wc -l | tr -d '[:space:]')"
    if [[ "${adr_count}" -lt 1 ]]; then
        log_warn "docs/adr/ contains no numbered Architecture Decision Records."
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

# Check .gitignore rules
if [[ -f "${REPO_ROOT}/.gitignore" ]]; then
    if ! grep -qE "(config/server\.conf|\*\.conf\b)" "${REPO_ROOT}/.gitignore"; then
        log_warn ".gitignore does not protect server.conf from accidental commit!"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

# Check .gitattributes line endings
if [[ -f "${REPO_ROOT}/.gitattributes" ]]; then
    if ! grep -q "eol=lf" "${REPO_ROOT}/.gitattributes"; then
        log_warn ".gitattributes does not enforce eol=lf for shell scripts!"
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

if [[ "${VIOLATIONS}" -eq 0 ]]; then
    log_success "GitHub readiness audit PASSED! Repository adheres to GitHub production standards."
    exit "${EXIT_CODE_SUCCESS}"
else
    log_error "GitHub readiness audit failed with ${VIOLATIONS} missing item(s)."
    exit "${EXIT_CODE_ERROR}"
fi
