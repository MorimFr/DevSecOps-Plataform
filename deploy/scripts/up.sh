#!/usr/bin/env bash
# Ordered, idempotent start of the stack:
#   preflight -> secrets -> build -> all services (healthy) -> wait for the SonarQube gate.
# The SonarQube bootstrap (default admin password replaced, anonymous users read-only) is run by
# the backend itself, at every SonarQube (re)start. nginx serves SonarQube (sonar.localhost origin,
# ADR-028) only while the backend reports the bootstrap verified for the running instance (fail
# closed, correction 1.1), so a plain `docker compose up` never exposes the default admin password either.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

skip_build=0
[[ "${1:-}" == "--no-build" ]] && skip_build=1

start=$(date +%s)
bash "$DSP_DEPLOY/scripts/preflight.sh"
bash "$DSP_DEPLOY/scripts/bootstrap.sh"

if (( skip_build == 0 )); then
    info "Building images"
    dc build --pull=false
fi

info "Starting the stack (waiting until healthy)"
dc up -d --wait --wait-timeout 480

info "Waiting for the SonarQube gate (backend-verified bootstrap)"
dc exec -T backend python -m app.healthcheck --wait-sonar 300 >/dev/null \
    || die "SonarQube gate still closed: see 'docker compose -p dsp logs backend'"
ok "SonarQube bootstrap verified by the backend; http://sonar.localhost:${DSP_PUBLIC_PORT}/sonarqube/ open"

elapsed=$(( $(date +%s) - start ))
ok "stack healthy in ${elapsed}s -> http://127.0.0.1:${DSP_PUBLIC_PORT}"
dc ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
