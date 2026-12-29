#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_cli_flags_extended.sh
# Purpose: Covers all previously untested per-script CLI flags (38/170 flags)
#          using real dry-run / temp-sandbox invocations (zero mocks in prod code,
#          zero hardcoded project SemVer literals).
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"

test_bootstrap_and_branch_protection_flags() {
    echo "=== Testing bootstrap-github.sh (10/10 flags) & configure-branch-protection.sh ==="

    local bsh="${REPO_ROOT}/.agents/scripts/bootstrap-github.sh"
    local cbp="${REPO_ROOT}/.agents/scripts/configure-branch-protection.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local rc=0
    local out=""
    out="$("${bsh}" --help 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh --help exits 0"
    assert_match 'bootstrap-github\.sh' "${out}" "bootstrap-github.sh --help prints usage"

    local bconf="${sandbox}/staging.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${bconf}" \
        --set "SERVER_IP=192.0.2.15" \
        --set "TARGET_ADMIN_SSH_PUBKEY=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest bootstrap@test" > /dev/null

    rc=0
    "${bsh}" --dry-run --repo "example-org/example-repo" --env staging --config "${bconf}" \
        --skip-secrets --skip-protection --reviewer-id "123456" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh --dry-run with --repo/--env/--config/--skip-secrets/--skip-protection/--reviewer-id exits 0"

    rc=0
    "${bsh}" --dry-run --repo "example-org/example-repo" --env staging \
        --skip-secrets --legacy-classic-protection --allow-free-plan > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh --dry-run --legacy-classic-protection --allow-free-plan exits 0"

    rc=0
    "${cbp}" --dry-run --repo "example-org/example-repo" --branch main --solo-maintainer --allow-free-plan > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "configure-branch-protection.sh --dry-run --allow-free-plan exits 0"

    cleanup_test_sandbox "${sandbox}"
}

test_bundle_generator_sync_and_release_flags() {
    echo "=== Testing build-release-bundle.sh, generate-test-conf.sh, sync-docs.sh & release-version.sh ==="

    local bundle="${REPO_ROOT}/.agents/scripts/build-release-bundle.sh"
    local gen="${REPO_ROOT}/.agents/scripts/generate-test-conf.sh"
    local syncd="${REPO_ROOT}/.agents/scripts/sync-docs.sh"
    local rel="${REPO_ROOT}/.agents/scripts/release-version.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local v_tar="${sandbox}/ver.tar.gz"
    local c_tar="${sandbox}/canon.tar.gz"
    local s_dir="${sandbox}/stage"
    local rc=0
    "${bundle}" --output "${v_tar}" --canonical "${c_tar}" --stage-dir "${s_dir}" --repo-root "${REPO_ROOT}" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "build-release-bundle.sh creates versioned, canonical & staged bundle"
    assert_file_exists "${c_tar}" "build-release-bundle.sh --canonical creates canonical archive"
    assert_file_exists "${s_dir}/deploy.sh" "build-release-bundle.sh --stage-dir extracts deploy.sh"
    assert_equals "$(sha256sum "${v_tar}" | awk '{print $1}')" "$(sha256sum "${c_tar}" | awk '{print $1}')" \
        "build-release-bundle.sh canonical archive matches versioned archive digest"

    # generate-test-conf.sh --file, --json, --json-stdin
    local kv="${sandbox}/overrides.kv"
    printf 'SERVER_IP="192.0.2.21"\nTARGET_HOSTNAME='\''node-01.example.invalid'\''\n' > "${kv}"
    local out_f="${sandbox}/from-file.conf"
    local out_j="${sandbox}/from-json.conf"
    local out_s="${sandbox}/from-stdin.conf"
    "${gen}" --output "${out_f}" --file "${kv}" > /dev/null 2>&1
    "${gen}" --output "${out_j}" --json '{"SERVER_IP":"192.0.2.22"}' > /dev/null 2>&1
    printf '{"SERVER_IP":"192.0.2.23"}' | "${gen}" --output "${out_s}" --json-stdin > /dev/null 2>&1
    assert_match 'SERVER_IP="192\.0\.2\.21"' "$(cat "${out_f}")" "generate-test-conf.sh --file applies overrides"
    assert_match 'SERVER_IP="192\.0\.2\.22"' "$(cat "${out_j}")" "generate-test-conf.sh --json applies overrides"
    assert_match 'SERVER_IP="192\.0\.2\.23"' "$(cat "${out_s}")" "generate-test-conf.sh --json-stdin applies overrides"

    # sync-docs.sh --dump
    local dump_out=""
    rc=0
    dump_out="$("${syncd}" --dump 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "sync-docs.sh --dump exits 0"
    assert_match 'TARGET_SSH_PORT' "${dump_out}" "sync-docs.sh --dump prints parameter markdown table"

    # release-version.sh --current & --tags
    local cur_ver=""
    local expected_ver=""
    expected_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    rc=0
    cur_ver="$("${rel}" --current 2>&1)" || rc=$?
    assert_equals "0" "${rc}" "release-version.sh --current exits 0"
    assert_equals "${expected_ver}" "${cur_ver}" "release-version.sh --current matches VERSION file"

    rc=0
    "${rel}" --tag > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "release-version.sh --tag fails closed outside branch 'main'"
    else
        log_test_fail "release-version.sh --tag fails closed outside branch 'main'" "Expected non-zero"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_matrix_sign_workflow_and_audit_flags() {
    echo "=== Testing run-vmware-matrix.sh, run-docker-matrix.sh, run-os-matrix.sh, sign-matrix-state.sh, dev-workflow.sh, worktree-cleanup.sh, audit-secrets.sh & update-agent-memory.sh ==="

    local vmat="${REPO_ROOT}/.agents/scripts/run-vmware-matrix.sh"
    local dmat="${REPO_ROOT}/.agents/scripts/run-docker-matrix.sh"
    local omat="${REPO_ROOT}/.agents/scripts/run-os-matrix.sh"
    local sign="${REPO_ROOT}/.agents/scripts/sign-matrix-state.sh"
    local devwf="${REPO_ROOT}/.agents/scripts/dev-workflow.sh"
    local wclean="${REPO_ROOT}/.agents/scripts/worktree-cleanup.sh"
    local asec="${REPO_ROOT}/.agents/scripts/audit-secrets.sh"
    local uam="${REPO_ROOT}/.agents/scripts/update-agent-memory.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local rc=0
    "${vmat}" --dry-run --reclone --no-record --no-verify-reboot --no-verify-live --profiles standalone-web > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --reclone --no-record --no-verify-reboot --no-verify-live exits 0"

    rc=0
    "${vmat}" --dry-run --snapshot-revert --profiles standalone-web > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --snapshot-revert exits 0"

    rc=0
    "${vmat}" --dry-run --cd > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --cd exits 0"

    rc=0
    "${vmat}" --dry-run --export-profiles > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-vmware-matrix.sh --dry-run --export-profiles exits 0"

    rc=0
    "${dmat}" --dry-run --no-record --target ubuntu-24.04 --profile standalone-web > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-docker-matrix.sh --dry-run --no-record exits 0"

    rc=0
    "${omat}" --dry-run --target ubuntu-24.04 --details "extended flag test" > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "run-os-matrix.sh --dry-run --details exits 0"

    # sign-matrix-state.sh --state & --profiles-manifest negative check (missing key)
    rc=0
    "${sign}" --state "${sandbox}/missing.json" --profiles-manifest "${REPO_ROOT}/.agents/knowledge/matrix-profiles.json" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "sign-matrix-state.sh fails closed with --state and --profiles-manifest when key missing"
    else
        log_test_fail "sign-matrix-state.sh fails closed with --state and --profiles-manifest when key missing" "Expected non-zero"
    fi

    # dev-workflow.sh --path & --reclone dry-run
    rc=0
    "${devwf}" worktree-new --branch feat/ext-dry --path "${sandbox}/wt" --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh worktree-new --path --dry-run exits 0"

    rc=0
    "${devwf}" release-pr --bump patch --snapshot-revert --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh release-pr --snapshot-revert --dry-run exits 0"

    # worktree-cleanup.sh --prune & --fetch rejected/safe in isolated non-mutating repo
    local wrepo="${sandbox}/wrepo"
    git init -b develop "${wrepo}" > /dev/null 2>&1
    git -C "${wrepo}" config user.name "Test"
    git -C "${wrepo}" config user.email "test@example.invalid"
    git -C "${wrepo}" config commit.gpgSign false
    printf 'ok\n' > "${wrepo}/f.txt"
    git -C "${wrepo}" add f.txt
    git -C "${wrepo}" commit -m "init" > /dev/null 2>&1
    rc=0
    (cd "${wrepo}" && "${wclean}" --prune > /dev/null 2>&1) || rc=$?
    if git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/main > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/main > /dev/null 2>&1; then
        assert_equals "0" "${rc}" "worktree-cleanup.sh --prune exits 0 cleanly when develop/main ref exists"
    else
        assert_equals "1" "${rc}" "worktree-cleanup.sh --prune fails closed in shallow checkout without develop/main refs"
    fi

    # Run worktree-cleanup.sh copied inside isolated repo so get_repo_root() resolves to wrepo
    mkdir -p "${wrepo}/.agents/scripts/lib" "${wrepo}/lib"
    cp "${wclean}" "${wrepo}/.agents/scripts/worktree-cleanup.sh"
    cp "${REPO_ROOT}/.agents/scripts/lib/common.sh" "${wrepo}/.agents/scripts/lib/common.sh"
    cp "${REPO_ROOT}/lib/constants.sh" "${wrepo}/lib/constants.sh"
    rc=0
    "${wrepo}/.agents/scripts/worktree-cleanup.sh" --prune > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "worktree-cleanup.sh --prune exits 0 cleanly inside isolated single-worktree repo"
    rc=0
    "${wrepo}/.agents/scripts/worktree-cleanup.sh" --fetch --dry-run > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "worktree-cleanup.sh --fetch fails closed without origin remote"
    else
        log_test_fail "worktree-cleanup.sh --fetch fails closed without origin remote" "Expected non-zero"
    fi

    # audit-secrets.sh --staged, --help, invalid option
    rc=0
    "${asec}" --staged > /dev/null 2>&1 || rc=$?
    if command -v gitleaks > /dev/null 2>&1 \
        || [[ -x "${HOME}/.local/bin/gitleaks" ]] \
        || (command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1); then
        assert_equals "0" "${rc}" "audit-secrets.sh --staged exits 0 cleanly when gitleaks/docker is available"
    else
        assert_equals "1" "${rc}" "audit-secrets.sh --staged fails closed when gitleaks and docker are unavailable"
    fi
    rc=0
    "${asec}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "audit-secrets.sh --help exits 0"
    rc=0
    "${asec}" --bad-flag > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "audit-secrets.sh rejects unknown flag"
    else
        log_test_fail "audit-secrets.sh rejects unknown flag" "Expected non-zero"
    fi

    # check-dnscrypt-advisories.sh CLI error branches
    local adv_sh="${REPO_ROOT}/.agents/scripts/check-dnscrypt-advisories.sh"
    rc=0
    "${adv_sh}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "check-dnscrypt-advisories.sh --help exits 0"
    rc=0
    "${adv_sh}" --bad-flag > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "check-dnscrypt-advisories.sh rejects unknown flag"
    else
        log_test_fail "check-dnscrypt-advisories.sh rejects unknown flag" "Expected non-zero"
    fi
    rc=0
    "${adv_sh}" --constants "${sandbox}/missing-constants.sh" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "check-dnscrypt-advisories.sh fails closed on missing constants file"
    else
        log_test_fail "check-dnscrypt-advisories.sh fails closed on missing constants file" "Expected non-zero"
    fi

    # sign-matrix-state.sh --help, invalid key, CI guard
    rc=0
    "${sign}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "sign-matrix-state.sh --help exits 0"
    rc=0
    "${sign}" --signing-key "INVALID" --state "${sandbox}/missing.json" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "sign-matrix-state.sh rejects malformed signing key fingerprint"
    else
        log_test_fail "sign-matrix-state.sh rejects malformed signing key fingerprint" "Expected non-zero"
    fi
    rc=0
    CI=true "${sign}" --signing-key "0000000000000000000000000000000000000000!" --state "${sandbox}/missing.json" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "sign-matrix-state.sh refuses execution when CI=true"
    else
        log_test_fail "sign-matrix-state.sh refuses execution when CI=true" "Expected non-zero"
    fi

    # enrich-sbom.sh additional error & normalization paths (missing file, bad constants hash, Z timestamp, duplicate dnscrypt)
    local enrich="${REPO_ROOT}/.agents/scripts/enrich-sbom.sh"
    local cur_ver=""
    cur_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    local dummy_arch="${sandbox}/e.tar.gz"
    printf 'arch\n' > "${dummy_arch}"
    rc=0
    "${enrich}" --sbom "${sandbox}/missing.json" --version "${cur_ver}" --archive "${dummy_arch}" --commit HEAD > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "enrich-sbom.sh fails closed on missing SBOM file"
    else
        log_test_fail "enrich-sbom.sh fails closed on missing SBOM file" "Expected non-zero"
    fi
    local bad_const="${sandbox}/bad_const.sh"
    printf 'readonly DNSCRYPT_UPSTREAM_VERSION="0.0.1"\nreadonly DNSCRYPT_SHA256_X86_64="bad"\nreadonly DNSCRYPT_SHA256_ARM64="bad"\nreadonly DNSCRYPT_SHA256_ARM="bad"\nreadonly DNSCRYPT_SHA256_I386="bad"\n' > "${bad_const}"
    local dup_bom="${sandbox}/dup.json"
    printf '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"dnscrypt-proxy","bom-ref":"pkg:github/DNSCrypt/dnscrypt-proxy@0.0.1"},{"name":"/tmp/x","bom-ref":"t"}]}\n' > "${dup_bom}"
    rc=0
    "${enrich}" --sbom "${dup_bom}" --version "${cur_ver}" --archive "${dummy_arch}" --commit HEAD --constants "${bad_const}" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "enrich-sbom.sh fails closed on invalid SHA-256 constant"
    else
        log_test_fail "enrich-sbom.sh fails closed on invalid SHA-256 constant" "Expected non-zero"
    fi

    # conf_engine.sh error & fidelity checks
    local conf_lib="${REPO_ROOT}/.agents/scripts/lib/conf_engine.sh"
    local c_out="${sandbox}/ce.conf"
    rc=0
    (
        # shellcheck source=.agents/scripts/lib/conf_engine.sh
        source "${conf_lib}"
        render_conf_preserving_comments "${REPO_ROOT}/config/server.conf.example" "${c_out}" '{"SERVER_IP":"192.0.2.99"}'
        verify_conf_comment_fidelity "${REPO_ROOT}/config/server.conf.example" "${c_out}"
    ) > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "conf_engine.sh render + verify fidelity passes"
    printf '# tampered comment\n' >> "${c_out}"
    rc=0
    (
        # shellcheck source=.agents/scripts/lib/conf_engine.sh
        source "${conf_lib}"
        verify_conf_comment_fidelity "${REPO_ROOT}/config/server.conf.example" "${c_out}"
    ) > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "conf_engine.sh verify_conf_comment_fidelity detects tampered comment"
    else
        log_test_fail "conf_engine.sh verify_conf_comment_fidelity detects tampered comment" "Expected non-zero"
    fi

    # update-agent-memory.sh --fix negative/usage check (invalid distro fails closed)
    rc=0
    "${uam}" --fix --distro "invalid-os" --title "bad" --desc "bad" > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "update-agent-memory.sh --fix rejects unsupported distro"
    else
        log_test_fail "update-agent-memory.sh --fix rejects unsupported distro" "Expected non-zero"
    fi

    cleanup_test_sandbox "${sandbox}"
}

test_bootstrap_live_with_fake_gh() {
    echo "=== Testing bootstrap-github.sh Non-Dry-Run Execution via Fake gh ==="

    local bsh="${REPO_ROOT}/.agents/scripts/bootstrap-github.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"
    local fake_bin="${sandbox}/bin"
    mkdir -p "${fake_bin}"
    local gh_log="${sandbox}/gh.log"
    cat << EOF > "${fake_bin}/gh"
#!/bin/bash
printf '%s\n' "\$*" >> "${gh_log}"
case "\$1 \$2" in
    "auth status") exit 0 ;;
    "api -X") exit 0 ;;
    "secret set")
        cat > /dev/null
        exit 0
        ;;
    "variable set")
        exit 0
        ;;
esac
exit 0
EOF
    chmod +x "${fake_bin}/gh"

    local dummy_key="${sandbox}/id_ed25519"
    local dummy_pub="${sandbox}/id_ed25519.pub"
    printf 'DUMMY_PRIVATE_KEY_FOR_TEST\n' > "${dummy_key}"
    chmod 600 "${dummy_key}"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestBootstrap bootstrap@test\n' > "${dummy_pub}"

    local bconf="${sandbox}/staging-live.conf"
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${bconf}" \
        --set "SERVER_IP=192.0.2.30" \
        --set "INITIAL_SSH_PORT=22" \
        --set "TARGET_SSH_PORT=2222" \
        --set "INITIAL_USER=ciadmin" \
        --set "TARGET_ADMIN_USER=ciadmin" \
        --set "INITIAL_AUTH_METHOD=key" \
        --set "INITIAL_PRIVILEGE_ESCALATION=sudo_nopasswd" \
        --set "INITIAL_SSH_KEY_PATH=${dummy_key}" \
        --set "TARGET_ADMIN_SSH_PUBKEY_FILE=${dummy_pub}" \
        --set "PRIMARY_DOMAIN=example.invalid" \
        --set "TARGET_HOSTNAME=staging.example.invalid" \
        --set "NGINX_BACKEND_HOST=127.0.0.1" \
        --set "NGINX_BACKEND_PORT=8080" > /dev/null

    local rc=0
    local out=""
    out="$(
        PATH="${fake_bin}:${PATH}" \
            STAGING_SSH_KNOWN_HOSTS="" \
            "${bsh}" --repo "example-org/example-repo" --env staging --config "${bconf}" --reviewer-id "424242" 2>&1
    )" || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh live run with --reviewer-id and key config succeeds"
    assert_match 'STAGING_SSH_KNOWN_HOSTS is not set' "${out}" "bootstrap-github.sh warns when STAGING_SSH_KNOWN_HOSTS is empty"
    assert_match 'repos/example-org/example-repo/environments/staging' "$(cat "${gh_log}")" "bootstrap-github.sh calls environments PUT endpoint"
    assert_match 'secret set STAGING_SSH_PRIVATE_KEY' "$(cat "${gh_log}")" "bootstrap-github.sh uploads STAGING_SSH_PRIVATE_KEY from key file"
    assert_match 'variable set STAGING_INITIAL_AUTH_METHOD' "$(cat "${gh_log}")" "bootstrap-github.sh uploads STAGING_INITIAL_AUTH_METHOD variable"

    # Without reviewer-id and with --skip-secrets
    rc=0
    out="$(
        PATH="${fake_bin}:${PATH}" \
            "${bsh}" --repo "example-org/example-repo" --env staging --skip-secrets 2>&1
    )" || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh live run with --skip-secrets and no reviewer succeeds"
    assert_match 'No --reviewer-id' "${out}" "bootstrap-github.sh warns when --reviewer-id is omitted"

    # Empty staging params warn cleanly
    rc=0
    out="$(
        PATH="${fake_bin}:${PATH}" \
            "${bsh}" --repo "example-org/example-repo" --env staging 2>&1
    )" || rc=$?
    assert_equals "0" "${rc}" "bootstrap-github.sh skips upload cleanly when no staging params provided"
    assert_match 'No staging host parameters' "${out}" "bootstrap-github.sh warns when no staging params supplied"

    # Error paths: invalid reviewer-id, unknown flag, missing config file
    rc=0
    "${bsh}" --repo "example-org/example-repo" --reviewer-id "abc" > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "bootstrap-github.sh rejects non-numeric --reviewer-id"
    rc=0
    "${bsh}" --repo "example-org/example-repo" --bogus-flag > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "bootstrap-github.sh rejects unknown option"
    rc=0
    "${bsh}" --repo "example-org/example-repo" --config "${sandbox}/missing.conf" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "bootstrap-github.sh fails closed on missing --config file"

    cleanup_test_sandbox "${sandbox}"
}

test_verify_live_server_orchestration() {
    echo "=== Testing verify-live-server.sh Dry-Run & Non-Dry-Run Probes ==="

    local vls="${REPO_ROOT}/.agents/scripts/verify-live-server.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"
    local fake_bin="${sandbox}/bin"
    mkdir -p "${fake_bin}"

    cat << 'SH' > "${fake_bin}/sleep"
#!/bin/bash
exit 0
SH
    cat << 'SH' > "${fake_bin}/timeout"
#!/bin/bash
shift
exec "$@"
SH
    cat << 'SH' > "${fake_bin}/ssh"
#!/bin/bash
args="$*"
if [[ "${args}" == *"root@"* ]]; then
    exit 255
fi
if [[ "${args}" == *" -R "* ]]; then
    exit "${FAKE_SSH_REV_RC:-1}"
fi
if [[ "${args}" == *" -L "* ]]; then
    exit "${FAKE_SSH_LOCAL_RC:-1}"
fi
exit "${FAKE_SSH_ADMIN_RC:-0}"
SH
    chmod +x "${fake_bin}/sleep" "${fake_bin}/timeout" "${fake_bin}/ssh"

    local dummy_key="${sandbox}/id_ed25519"
    local dummy_pub="${sandbox}/id_ed25519.pub"
    printf 'DUMMY_KEY\n' > "${dummy_key}"
    chmod 600 "${dummy_key}"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestVerifyLive verify@test\n' > "${dummy_pub}"

    # Start a minimal real TCP SSH banner listener on a non-ephemeral loopback port (20000-31999)
    local srv_port_file="${sandbox}/port.txt"
    python3 - "${srv_port_file}" << 'PYEOF' &
import socket
import sys
import time

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
bound = False
for candidate in range(22400, 29000):
    try:
        srv.bind(("127.0.0.1", candidate))
        bound = True
        break
    except OSError:
        continue
if not bound:
    sys.exit(1)
srv.listen(8)
srv.settimeout(0.5)
port = srv.getsockname()[1]
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(str(port))
deadline = time.time() + 60.0
while time.time() < deadline:
    try:
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_TestBanner\r\n")
        conn.close()
    except socket.timeout:
        pass
    except OSError:
        break
srv.close()
PYEOF
    local srv_pid=$!

    local tries=0
    while [[ ! -s "${srv_port_file}" && "${tries}" -lt 30 ]]; do
        sleep 0.1
        tries=$((tries + 1))
    done
    local live_port
    live_port="$(cat "${srv_port_file}")"

    local mode
    for mode in no local yes; do
        local vconf="${sandbox}/live-${mode}.conf"
        "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
            --output "${vconf}" \
            --set "SERVER_IP=127.0.0.1" \
            --set "INITIAL_USER=ciadmin" \
            --set "TARGET_ADMIN_USER=ciadmin" \
            --set "INITIAL_SSH_PORT=22" \
            --set "TARGET_SSH_PORT=${live_port}" \
            --set "INITIAL_AUTH_METHOD=key" \
            --set "INITIAL_PRIVILEGE_ESCALATION=sudo_nopasswd" \
            --set "INITIAL_SSH_KEY_PATH=${dummy_key}" \
            --set "TARGET_ADMIN_SSH_PUBKEY_FILE=${dummy_pub}" \
            --set "PRIMARY_DOMAIN=example.invalid" \
            --set "TARGET_HOSTNAME=live.example.invalid" \
            --set "SSH_ALLOW_TCP_FORWARDING=${mode}" > /dev/null

        local rc=0
        local out=""
        out="$("${vls}" --config "${vconf}" --dry-run 2>&1)" || rc=$?
        assert_equals "0" "${rc}" "verify-live-server.sh --dry-run succeeds for forwarding=${mode}"
        assert_match "SSH_ALLOW_TCP_FORWARDING=${mode}" "${out}" "verify-live-server.sh --dry-run previews forwarding=${mode}"

        rc=0
        out="$(
            PATH="${fake_bin}:${PATH}" \
                FAKE_SSH_ADMIN_RC=0 \
                FAKE_SSH_LOCAL_RC=1 \
                FAKE_SSH_REV_RC=1 \
                "${vls}" --config "${vconf}" 2>&1
        )" || rc=$?
        assert_match 'LIVE VERIFICATION SUMMARY' "${out}" "verify-live-server.sh prints summary for forwarding=${mode}"
        assert_match 'External Hardened SSH Port' "${out}" "verify-live-server.sh probes target SSH port for forwarding=${mode}"
    done

    # Exercise error branches (missing config, unknown flag, template refusal)
    local rc=0
    "${vls}" > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "verify-live-server.sh rejects missing --config"
    rc=0
    "${vls}" --unknown-opt > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "verify-live-server.sh rejects unknown option"
    rc=0
    "${vls}" --config "${REPO_ROOT}/config/server.conf.example" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "verify-live-server.sh refuses live probe using server.conf.example"
    rc=0
    "${vls}" --config "${sandbox}/absent.conf" > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "verify-live-server.sh fails closed on missing config file"

    kill "${srv_pid}" 2> /dev/null || true
    wait "${srv_pid}" 2> /dev/null || true
    cleanup_test_sandbox "${sandbox}"
}

test_dev_workflow_and_enrich_sbom_happy_paths() {
    echo "=== Testing dev-workflow.sh CLI Paths & enrich-sbom.sh Full Normalization ==="

    local devwf="${REPO_ROOT}/.agents/scripts/dev-workflow.sh"
    local enrich="${REPO_ROOT}/.agents/scripts/enrich-sbom.sh"
    local sandbox
    sandbox="$(create_test_sandbox)"

    local rc=0
    "${devwf}" --help > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh --help exits 0"
    rc=0
    "${devwf}" > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh with no args exits 3"
    rc=0
    "${devwf}" doctor check > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh rejects duplicate subcommands"
    rc=0
    "${devwf}" worktree-new > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh worktree-new rejects missing --branch"
    rc=0
    "${devwf}" worktree-new --branch main > /dev/null 2>&1 || rc=$?
    assert_equals "1" "${rc}" "dev-workflow.sh worktree-new refuses reserved branch 'main'"
    rc=0
    "${devwf}" release-pr --bump bogus > /dev/null 2>&1 || rc=$?
    assert_equals "3" "${rc}" "dev-workflow.sh release-pr rejects invalid --bump"
    rc=0
    "${devwf}" doctor --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh doctor --dry-run exits 0"
    rc=0
    "${devwf}" check --fix --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh check --fix --dry-run exits 0"
    rc=0
    "${devwf}" pr-develop --auto-squash --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh pr-develop --auto-squash --dry-run exits 0"
    rc=0
    "${devwf}" worktree-prune --dry-run > /dev/null 2>&1 || rc=$?
    if git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/develop > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/remotes/origin/main > /dev/null 2>&1 \
        || git -C "${REPO_ROOT}" rev-parse --verify refs/heads/main > /dev/null 2>&1; then
        assert_equals "0" "${rc}" "dev-workflow.sh worktree-prune --dry-run exits 0 when develop/main ref exists"
    else
        assert_equals "1" "${rc}" "dev-workflow.sh worktree-prune --dry-run fails closed in shallow checkout without develop/main refs"
    fi
    rc=0
    "${devwf}" promote-main --dry-run > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "dev-workflow.sh promote-main --dry-run exits 0"
    rc=0
    PATH="${sandbox}" "${devwf}" doctor > /dev/null 2>&1 || rc=$?
    if ((rc != 0)); then
        log_test_pass "dev-workflow.sh doctor fails closed when tools are missing on PATH"
    else
        log_test_fail "dev-workflow.sh doctor fails closed when tools are missing on PATH" "Expected non-zero"
    fi

    # Full happy-path enrich-sbom.sh (CycloneDX 1.7 -> 1.6, /tmp cleanup, duplicate dnscrypt, deterministic UUIDv5)
    local cur_ver
    cur_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
    local arch="${sandbox}/bundle.tar.gz"
    printf 'reproducible-test-archive\n' > "${arch}"
    local bom="${sandbox}/bom.cdx.json"
    # shellcheck disable=SC2016 # Literal JSON "$schema" key, not a shell variable
    printf '{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json","components":[{"name":"/tmp/ephemeral","bom-ref":"tmp"},{"name":"dnscrypt-proxy","bom-ref":"pkg:github/DNSCrypt/dnscrypt-proxy@0.0.1"},{"name":"bash","bom-ref":"pkg:deb/ubuntu/bash"}]}\n' > "${bom}"
    rc=0
    "${enrich}" --sbom "${bom}" --version "${cur_ver}" --archive "${arch}" --commit HEAD > /dev/null 2>&1 || rc=$?
    assert_equals "0" "${rc}" "enrich-sbom.sh happy path normalizes CycloneDX 1.7 SBOM"
    local check_out=""
    check_out="$(
        python3 - "${bom}" << 'PYEOF'
import json
import sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert_ok = (
    d.get("specVersion") == "1.6"
    and "bom-1.6.schema.json" in d.get("$schema", "")
    and d.get("serialNumber", "").startswith("urn:uuid:")
    and not any(str(c.get("name", "")).startswith("/tmp/") for c in d.get("components", []))  # noqa: S108  # justified: asserting zero stale build paths, not creating temp files
    and any("linux_x86_64" in str(c) for c in d.get("components", []))
)
print("OK" if assert_ok else "BAD")
PYEOF
    )"
    assert_equals "OK" "${check_out}" "enrich-sbom.sh outputs specVersion 1.6, UUIDv5, linux_* URLs, and zero /tmp entries"

    cleanup_test_sandbox "${sandbox}"
}

main() {
    test_bootstrap_and_branch_protection_flags
    test_bundle_generator_sync_and_release_flags
    test_matrix_sign_workflow_and_audit_flags
    test_bootstrap_live_with_fake_gh
    test_verify_live_server_orchestration
    test_dev_workflow_and_enrich_sbom_happy_paths

    echo ""
    echo "Extended CLI Flag Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
