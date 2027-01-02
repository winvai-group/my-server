# ==============================================================================
# Makefile - Unified Developer Experience (DX) Entrypoint
# ==============================================================================
SHELL := /bin/bash
.DEFAULT_GOAL := help

SCRIPT_FILES := $(shell find . \( -name "*.sh" -o -name "*.sh.template" -o -path "./.agents/hooks/git-hooks/*" \) -not -path "./.git/*" -not -path "./coverage/*" -not -name "*.sample" | sort)

.PHONY: help doctor check-tools lint lint-python syntax shellcheck yamllint actionlint format format-fix test coverage \
        audit audit-secrets trivy check-pins check worktree-new pr-develop worktree-prune release-pr promote-main \
        matrix matrix-dry-run matrix-profiles export-profiles vmware-matrix vmware-dry-run vmware-flags-test \
        vmware-cd cd cd-dry-run verify-live verify-live-dry-run gatekeeper worktree-clean hooks github-bootstrap clean

help: ## Show available Makefile targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make <target>\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Code Quality & Linting
doctor: ## Verify all 10 required DevSecOps CLI tools are present on PATH (fail-closed)
	.agents/scripts/dev-workflow.sh doctor

check-tools: doctor ## Alias for doctor

lint: syntax shellcheck lint-python format yamllint actionlint ## Run all static checks (syntax, ShellCheck, inline Python/Ruff, shfmt, YAML, actionlint)

lint-python: ## Run AST syntax + Ruff (E,F,B,S) SAST across all inline python3 blocks (fail-closed)
	.agents/scripts/audit-inline-python.sh

syntax: ## Validate Bash syntax (bash -n) across all scripts
	@status=0; \
	for file in $(SCRIPT_FILES); do \
		bash -n "$${file}" || status=1; \
	done; \
	exit "$${status}"

shellcheck: ## Run ShellCheck static analysis across all scripts, templates, and tests (fail-closed)
	@command -v shellcheck > /dev/null 2>&1 || { echo "[ERROR] shellcheck is required. See README.md Section 8 / CONTRIBUTING.md." >&2; exit 1; }
	find . \( -name "*.sh" -o -name "*.sh.template" -o -path "./.agents/hooks/git-hooks/*" \) \
		-not -path "./.git/*" -not -path "./coverage/*" -not -name "*.sample" -print0 \
		| xargs -0 -P "$$(nproc 2>/dev/null || echo 2)" -n 1 shellcheck -x -e SC1090,SC1091

yamllint: ## Validate YAML files (.github, .yamllint.yml, .pre-commit-config.yaml) (fail-closed)
	@command -v yamllint > /dev/null 2>&1 || { echo "[ERROR] yamllint is required (no PyYAML fallback). See README.md Section 8 / CONTRIBUTING.md." >&2; exit 1; }
	yamllint -c .yamllint.yml .github .yamllint.yml .pre-commit-config.yaml

actionlint: ## Validate GitHub Actions workflows (fail-closed)
	@command -v actionlint > /dev/null 2>&1 || { echo "[ERROR] actionlint is required. See README.md Section 8 / CONTRIBUTING.md." >&2; exit 1; }
	actionlint

format: ## Check Google Shell Style formatting (shfmt)
	.agents/scripts/format-code.sh --check

format-fix: ## Auto-format all shell scripts in-place (shfmt)
	.agents/scripts/format-code.sh --fix

##@ Testing & Coverage
test: ## Run automated unit and integration test suite
	tests/run_tests.sh

coverage: ## Generate kcov line coverage report under coverage/
	.agents/scripts/run-coverage.sh

##@ Security & Production Audits
audit: ## Run Zero Magic Numbers, Doc Sync, and GitHub Readiness audits
	.agents/scripts/audit-magic-numbers.sh
	.agents/scripts/audit-doc-sync.sh
	.agents/scripts/audit-github.sh

audit-secrets: ## Run Gitleaks secret leak scan across repository
	.agents/scripts/audit-secrets.sh

trivy: ## Run honest Trivy SBOM vulnerability scan + secondary secret scan (fail-closed)
	@command -v trivy > /dev/null 2>&1 || { echo "[ERROR] trivy is required. See README.md Section 8 / CONTRIBUTING.md." >&2; exit 1; }
	@set -euo pipefail; \
	tmp_dir="$$(mktemp -d)"; \
	trap 'rm -rf "$${tmp_dir}"' EXIT; \
	ver="$$(tr -d '[:space:]' < VERSION)"; \
	.agents/scripts/build-release-bundle.sh --output "$${tmp_dir}/bundle.tar.gz" --stage-dir "$${tmp_dir}/stage"; \
	trivy fs --format cyclonedx --output "$${tmp_dir}/sbom.cdx.json" "$${tmp_dir}/stage"; \
	.agents/scripts/enrich-sbom.sh --sbom "$${tmp_dir}/sbom.cdx.json" --version "$${ver}" --archive "$${tmp_dir}/bundle.tar.gz" --commit HEAD; \
	python3 -c 'import json; import sys; comps = json.load(open(sys.argv[1], encoding="utf-8")).get("components", []); sys.exit(0 if isinstance(comps, list) and len(comps) >= 1 else 1)' "$${tmp_dir}/sbom.cdx.json"; \
	trivy sbom --severity CRITICAL,HIGH --exit-code 1 "$${tmp_dir}/sbom.cdx.json"; \
	trivy fs --scanners secret --severity CRITICAL,HIGH --exit-code 1 --skip-dirs .git,coverage .

check-pins: ## Check non-Dependabot pinned tool versions, advisories, and container digests
	.agents/scripts/check-upstream-pins.sh --format text

##@ OS Matrix & Release Governance
PROFILES ?= all

matrix: ## Run containerized Ubuntu 24.04 & 26.04 x 4-profile matrix validation (PROFILES=all|list)
	.agents/scripts/run-docker-matrix.sh --profiles "$(PROFILES)"

matrix-dry-run: ## Preview containerized Ubuntu 24.04 & 26.04 x 4-profile matrix commands without executing
	.agents/scripts/run-docker-matrix.sh --profiles "$(PROFILES)" --dry-run

matrix-profiles: ## Strictly validate .agents/knowledge/matrix-profiles.json (fail-closed)
	bash -c 'source .agents/scripts/lib/os_matrix_def.sh && validate_matrix_profiles_manifest'

export-profiles: ## Export git-ignored local config/profiles/*.conf (mode 0600; optional PROFILES=..., TARGET=...)
	.agents/scripts/generate-profile-confs.sh --profiles "$(PROFILES)"

vmware-matrix: ## Run sequential Ubuntu 24.04 & 26.04 x 4-profile VMware E2E (1 VM at a time, reboot + live)
	.agents/scripts/run-vmware-matrix.sh --reclone --profiles "$(PROFILES)" --verify-reboot --verify-live

vmware-dry-run: ## Preview sequential Ubuntu 24.04 & 26.04 x 4-profile VMware orchestration without booting VMs
	.agents/scripts/run-vmware-matrix.sh --profiles "$(PROFILES)" --verify-reboot --verify-live --dry-run

vmware-flags-test: ## Run real VMware CLI flag & 7-step idempotency verification suite (WP-12)
	.agents/scripts/verify-flags-vmware.sh

vmware-cd: ## Deploy verified release to Content Delivery VMware clone
	.agents/scripts/run-vmware-matrix.sh --cd

cd: ## Deploy verified release to any target server (CD_CONFIG=path/to/server.conf)
	.agents/scripts/run-cd-deploy.sh --config "$(CD_CONFIG)"

cd-dry-run: ## Preview server-agnostic CD deployment (CD_CONFIG=path/to/server.conf)
	.agents/scripts/run-cd-deploy.sh --config "$(CD_CONFIG)" --dry-run

verify-live: ## Run non-destructive live-server verification (CD_CONFIG=path/to/server.conf)
	.agents/scripts/verify-live-server.sh --config "$(CD_CONFIG)"

verify-live-dry-run: ## Preview non-destructive live-server verification (CD_CONFIG=path/to/server.conf)
	.agents/scripts/verify-live-server.sh --config "$(CD_CONFIG)" --dry-run

gatekeeper: ## Display Ubuntu 24.04 & 26.04 dual-tier Main Branch Gatekeeper summary
	.agents/scripts/gatekeeper-main.sh --summary

worktree-clean: ## Preview merged/stale agent worktrees (use --prune to remove)
	.agents/scripts/worktree-cleanup.sh --dry-run

worktree-prune: ## Prune merged/stale agent worktrees and local branches
	.agents/scripts/worktree-cleanup.sh --prune

##@ Automated Workflow (dev-workflow.sh)
worktree-new: ## Create clean worktree from origin/develop (BRANCH=feat/<name>)
	.agents/scripts/dev-workflow.sh worktree-new --branch "$(BRANCH)"

check: doctor ## Run unified local quality gate (doctor, lint, test, audit, audit-secrets, trivy, sync-docs)
	.agents/scripts/dev-workflow.sh check

pr-develop: ## Rebase onto origin/develop, run check, push, and open/update PR -> develop
	.agents/scripts/dev-workflow.sh pr-develop

release-pr: ## Verify Docker+VMware matrix, bump SemVer, and open PR -> develop (BUMP=patch|minor|major)
	.agents/scripts/dev-workflow.sh release-pr --bump "$(BUMP)"

promote-main: ## Verify VERSION, CHANGELOG & Gatekeeper on develop and open Release PR -> main
	.agents/scripts/dev-workflow.sh promote-main

##@ Setup & GitHub Automation
hooks: ## Install repository pre-commit and pre-push Git hooks
	.agents/hooks/install-git-hooks.sh

github-bootstrap: ## Preview declarative GitHub Rulesets & Environments governance (use --apply to mutate)
	governance/apply-governance.sh

clean: ## Remove generated coverage artifacts and temporary test files
	rm -rf coverage
