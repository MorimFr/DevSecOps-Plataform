#!/usr/bin/env bash
# Static checks and unit tests, all inside pinned containers (nothing installed on the host):
#   compose config (base + test overlay), Hadolint, ShellCheck, backend + scanner (Ruff,
#   mypy --strict, pytest incl. the shared-schema drift test, coverage floors), frontend (tsc strict + Vite build),
#   nginx -t, secret-scan guard for deploy/secrets.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

HADOLINT_IMAGE="hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d"
SHELLCHECK_IMAGE="koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149"
failures=0
step() {
    local name="$1"; shift
    if "$@"; then ok "$name"; else fail "$name"; failures=$((failures + 1)); fi
}

root_w="$DSP_ROOT"

compose_config() {
    # Validates the Compose model. Needs the secret files to exist (run `make bootstrap`).
    secrets_present || bash "$DSP_DEPLOY/scripts/bootstrap.sh" >/dev/null
    dc config --quiet && DSP_COMPOSE_TEST=1 dc config --quiet
}
hadolint() {
    docker run --rm -i --network none "$HADOLINT_IMAGE" hadolint --failure-threshold warning - <"$DSP_ROOT/$1"
}
shellcheck() {
    docker run --rm --network none -v "$root_w:/mnt:ro" -w /mnt "$SHELLCHECK_IMAGE" \
        --severity=warning --external-sources deploy/scripts/*.sh deploy/tests/*.sh deploy/nginx/entrypoint.sh
}
py_tests() {
    # Root context (shared/dsp_common). The test stage runs Ruff, mypy --strict, pytest and the
    # coverage floors (TESTING-STRATEGY section 3); the build fails if any of them fails.
    docker build -q --target test -f "$DSP_ROOT/$1/Dockerfile" -t "dsp/$1:test" "$DSP_ROOT" >/dev/null
}
nginx_config() {
    # nginx -t on the built frontend image, with the entrypoint's generated includes.
    # shellcheck disable=SC2016  # $http_host is nginx syntax, not a shell variable
    local script='
mkdir -p /tmp/nginx/client_body /tmp/nginx/proxy /tmp/nginx/fastcgi /tmp/nginx/uwsgi /tmp/nginx/scgi
echo "map \$http_host \$dsp_vhost { default \"\"; }" > /tmp/nginx/vhosts.conf
echo "listen 127.0.0.1:8080;" > /tmp/nginx/listen.conf
echo "listen 127.0.0.1:8080 default_server;" > /tmp/nginx/listen-default.conf
echo "return 302 http://sonar.localhost:3000/sonarqube/;" > /tmp/nginx/sonar-redirect.conf
nginx -t -q -c /etc/nginx/nginx.conf'
    docker build -q --target runtime -f "$DSP_ROOT/frontend/Dockerfile" -t dsp/frontend:check "$DSP_ROOT" >/dev/null \
        && docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --user 101:101 \
            --entrypoint sh dsp/frontend:check -c "$script"
}
frontend_build() {
    docker build -q --target build -f "$DSP_ROOT/frontend/Dockerfile" -t dsp/frontend:build "$DSP_ROOT" >/dev/null
}
secrets_ignored() {
    git -C "$DSP_ROOT" check-ignore -q deploy/secrets/postgres_password \
        && [[ -z "$(git -C "$DSP_ROOT" ls-files deploy/secrets | grep -v 'README.md$' || true)" ]]
}

step "compose config valid" compose_config
step "hadolint backend/Dockerfile" hadolint backend/Dockerfile
step "hadolint scanner/Dockerfile" hadolint scanner/Dockerfile
step "hadolint frontend/Dockerfile" hadolint frontend/Dockerfile
step "shellcheck deploy scripts" shellcheck
step "backend: ruff, mypy --strict, pytest" py_tests backend
step "scanner: ruff, mypy --strict, pytest" py_tests scanner
step "frontend: tsc strict + vite build" frontend_build
step "nginx configuration (nginx -t)" nginx_config
step "deploy/secrets git-ignored and untracked" secrets_ignored

if (( failures > 0 )); then
    fail "$failures check(s) failed"
    exit 1
fi
ok "all checks passed"
