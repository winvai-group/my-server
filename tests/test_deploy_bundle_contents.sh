#!/bin/bash
# ==============================================================================
# linux-hardening-setup: tests/test_deploy_bundle_contents.sh
# Purpose: Unit tests for WP-01 allowlisted bundle packaging and defense-in-depth
#          tarball verification in deploy.sh.
# ==============================================================================

set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${TEST_DIR}/.." && pwd)"

# shellcheck source=tests/framework.sh
source "${TEST_DIR}/framework.sh"
# Source deploy.sh directly so kcov tracks real function coverage (not a /tmp sed copy).
# shellcheck source=deploy.sh
source "${REPO_ROOT}/deploy.sh"

run_deploy_bundle_tests() {
    echo "=== Running WP-01 Allowlisted Bundle Packaging Tests ==="

    local sandbox
    sandbox="$(create_test_sandbox)"
    # shellcheck disable=SC2064
    trap "cleanup_test_sandbox '${sandbox}'" EXIT

    # Create synthetic workspace with runtime files and canary secrets
    local ws="${sandbox}/workspace"
    mkdir -p "${ws}/config/profiles" "${ws}/lib" "${ws}/templates" "${ws}/.agents/scripts" "${ws}/.git" "${ws}/.github" "${ws}/tests"
    cp "${REPO_ROOT}/.agents/scripts/build-release-bundle.sh" "${ws}/.agents/scripts/"
    chmod +x "${ws}/.agents/scripts/build-release-bundle.sh"
    printf '#!/bin/bash\n' > "${ws}/deploy.sh"
    printf '#!/bin/bash\n' > "${ws}/setup.sh"
    printf '2.6.1\n' > "${ws}/VERSION"
    printf 'MIT\n' > "${ws}/LICENSE"
    printf '# EN\n' > "${ws}/README.md"
    printf '# RU\n' > "${ws}/README_RU.md"
    cp "${REPO_ROOT}/config/server.conf.example" "${ws}/config/server.conf.example"
    printf '#!/bin/bash\n' > "${ws}/lib/dummy.sh"
    printf 'tpl\n' > "${ws}/templates/dummy.template"

    # Canary secrets that must NEVER appear in the bundle
    "${REPO_ROOT}/.agents/scripts/generate-test-conf.sh" \
        --output "${ws}/config/prod.conf" \
        --set 'INITIAL_PASSWORD=SUPER_SECRET_INIT_PW' \
        --set 'SUDO_PASSWORD=SUPER_SECRET_SUDO_PW' > /dev/null
    printf 'SECRET=1\n' > "${ws}/config/profiles/x.conf"
    printf 'LAB=1\n' > "${ws}/config/vmware-lab.conf"
    printf 'API_KEY=leak\n' > "${ws}/.env"
    printf 'PRIVATE KEY\n' > "${ws}/id_ed25519"
    printf 'KEY\n' > "${ws}/server.key"
    printf 'CERT\n' > "${ws}/cert.pem"
    printf 'audit\n' > "${ws}/.agents/break-glass-audit.log"
    printf 'host key\n' > "${ws}/known_hosts"
    printf 'secret\n' > "${ws}/debug.log"
    printf 'stray log\n' > "${ws}/lib/debug.log"
    printf 'stray env\n' > "${ws}/templates/.env.local"

    local out_tar="${sandbox}/bundle.tar.gz"
    build_deploy_bundle "${ws}" "${ws}/config/prod.conf" "${out_tar}" "ssh-ed25519 AAAATEST user@test" "secadmin"

    local contents
    contents="$(tar -tzf "${out_tar}")"

    local canary
    for canary in "prod.conf" "profiles/x.conf" "vmware-lab.conf" ".env" "id_ed25519" "server.key" "cert.pem" "break-glass-audit.log" "known_hosts" "debug.log" ".git" ".agents" ".github" "tests/"; do
        if grep -qF "${canary}" <<< "${contents}"; then
            log_test_fail "Bundle excludes canary '${canary}'" "Found forbidden entry in tarball"
        else
            log_test_pass "Bundle excludes canary '${canary}'"
        fi
    done

    if grep -qE '(^|/)config/server\.conf$' <<< "${contents}"; then
        log_test_pass "Bundle includes active config as config/server.conf"
    else
        log_test_fail "Bundle includes active config as config/server.conf" "Missing from tarball"
    fi
    if grep -qE '(^|/)config/server\.conf\.example$' <<< "${contents}"; then
        log_test_pass "Bundle includes config/server.conf.example"
    else
        log_test_fail "Bundle includes config/server.conf.example" "Missing from tarball"
    fi

    # Verify passwords were stripped inside bundle config/server.conf
    local extracted_conf="${sandbox}/extracted-server.conf"
    tar -xzOf "${out_tar}" ./config/server.conf > "${extracted_conf}" 2> /dev/null \
        || tar -xzOf "${out_tar}" config/server.conf > "${extracted_conf}"
    local conf_txt
    conf_txt="$(< "${extracted_conf}")"
    if grep -qE 'SUPER_SECRET_INIT_PW|SUPER_SECRET_SUDO_PW' <<< "${conf_txt}"; then
        log_test_fail "Bundle config strips plaintext passwords" "Found plaintext password in extracted config/server.conf"
    else
        log_test_pass "Bundle config strips plaintext passwords"
    fi
    if grep -qE '^INITIAL_PASSWORD=""$' <<< "${conf_txt}"; then
        log_test_pass "INITIAL_PASSWORD is empty string in bundle config"
    else
        log_test_fail "INITIAL_PASSWORD is empty string in bundle config" "Not empty"
    fi
    if grep -qE '^SUDO_PASSWORD=""$' <<< "${conf_txt}"; then
        log_test_pass "SUDO_PASSWORD is empty string in bundle config"
    else
        log_test_fail "SUDO_PASSWORD is empty string in bundle config" "Not empty"
    fi

    # Defense-in-depth: verify_bundle_tarball MUST fail closed when a forbidden file is injected
    local tamper_dir="${sandbox}/tamper"
    mkdir -p "${tamper_dir}/config"
    printf 'leak\n' > "${tamper_dir}/config/prod.conf"
    local tamper_tar="${sandbox}/tamper.tar.gz"
    tar -czf "${tamper_tar}" -C "${tamper_dir}" .
    local rc=0
    (verify_bundle_tarball "${tamper_tar}" > /dev/null 2>&1) || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify_bundle_tarball fails closed on unexpected *.conf"
    else
        log_test_fail "verify_bundle_tarball fails closed on unexpected *.conf" "Exited 0 despite forbidden prod.conf"
    fi

    # Defense-in-depth: verify_bundle_tarball rejects unsafe symlinks
    local sym_dir="${sandbox}/sym_tamper"
    mkdir -p "${sym_dir}/lib"
    ln -s "/etc/passwd" "${sym_dir}/lib/leak"
    local sym_tar="${sandbox}/sym_tamper.tar.gz"
    tar -czf "${sym_tar}" -C "${sym_dir}" .
    rc=0
    (verify_bundle_tarball "${sym_tar}" > /dev/null 2>&1) || rc=$?
    if ((rc != 0)); then
        log_test_pass "verify_bundle_tarball fails closed on absolute symlink target"
    else
        log_test_fail "verify_bundle_tarball fails closed on absolute symlink target" "Exited 0 despite /etc/passwd symlink"
    fi

    # sanitize_bundle_config strips exported secret variables too
    local exp_conf="${sandbox}/export.conf"
    printf 'export INITIAL_PASSWORD="EXPORTED_SECRET_PW"\nexport SUDO_PASSWORD="EXPORTED_SUDO_PW"\n' > "${exp_conf}"
    sanitize_bundle_config "${exp_conf}" "" ""
    local exp_txt
    exp_txt="$(< "${exp_conf}")"
    if grep -qE 'EXPORTED_SECRET_PW|EXPORTED_SUDO_PW' <<< "${exp_txt}"; then
        log_test_fail "sanitize_bundle_config strips export INITIAL_PASSWORD/SUDO_PASSWORD" "Found exported secret: ${exp_txt}"
    else
        log_test_pass "sanitize_bundle_config strips export INITIAL_PASSWORD/SUDO_PASSWORD"
    fi

    # Fallback path (no .agents/scripts/build-release-bundle.sh, simulating extracted release tarball)
    rm -rf "${ws}/.agents"
    local fallback_tar="${sandbox}/fallback.tar.gz"
    build_deploy_bundle "${ws}" "${ws}/config/prod.conf" "${fallback_tar}" "" "secadmin"
    local fb_contents
    fb_contents="$(tar -tzf "${fallback_tar}")"
    if grep -qE 'prod\.conf|\.env|id_ed25519|known_hosts' <<< "${fb_contents}"; then
        log_test_fail "Fallback bundle builder excludes canary secrets" "Found forbidden entry"
    else
        log_test_pass "Fallback bundle builder excludes canary secrets"
    fi

    cleanup_test_sandbox "${sandbox}"
    trap - EXIT
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    run_deploy_bundle_tests
    echo ""
    echo "Deploy Bundle Tests Completed: ${TEST_PASSED}/${TEST_COUNT} passed."
    ((TEST_FAILED == 0)) || exit 1
fi
