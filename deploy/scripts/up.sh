#!/usr/bin/env bash
# Ordered, idempotent start of the stack:
#   preflight -> secrets -> build -> postgres, sonarqube, backend, scanner (healthy)
#   -> SonarQube bootstrap (default admin password replaced) -> frontend (healthy).
# The frontend, the only published service, starts only after the SonarQube bootstrap, so the
# default admin password is never reachable through 127.0.0.1 (SECURITY section 4).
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

info "Starting postgres, sonarqube, backend, scanner (waiting until healthy)"
dc up -d --wait --wait-timeout 420 postgres sonarqube backend scanner

info "Bootstrapping SonarQube"
dc exec -T backend python -m app.sonar.bootstrap >/dev/null \
    || die "SonarQube bootstrap failed: see 'docker compose -p dsp logs backend'"
ok "SonarQube bootstrap verified (default admin password rejected, anonymous users read-only)"

info "Starting frontend"
dc up -d --wait --wait-timeout 120 frontend

elapsed=$(( $(date +%s) - start ))
ok "stack healthy in ${elapsed}s -> http://127.0.0.1:${DSP_PUBLIC_PORT}"
dc ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
