#!/usr/bin/env bash
# Full reset of THIS platform (SECURITY section 9): removes the dsp containers, networks and
# volumes (SonarQube + PostgreSQL data). Nothing outside the Compose project "dsp" is touched.
# Generated secrets are kept unless DSP_RESET_SECRETS=yes.
#
# Destructive by design, so it asks for confirmation. Non-interactive use: DSP_CONFIRM_RESET=yes.
# Note: volumes are deleted, not overwritten; disk blocks are freed, not erased (RR-3).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$DSP_PROJECT")"
info "This removes the Compose project '$DSP_PROJECT': its containers, networks and volumes:"
if [[ -n "$volumes" ]]; then
    while read -r v; do info "  - volume $v"; done <<<"$volumes"
else
    info "  (no volumes)"
fi
[[ "${DSP_RESET_SECRETS:-no}" == "yes" ]] && info "  - generated secrets in deploy/secrets/"

if [[ "${DSP_CONFIRM_RESET:-}" != "yes" ]]; then
    [[ -t 0 ]] || die "refusing to reset without confirmation (set DSP_CONFIRM_RESET=yes)"
    read -r -p "Type 'reset' to continue: " answer
    [[ "$answer" == "reset" ]] || die "aborted"
fi

dc down --volumes --remove-orphans --timeout 30

if [[ "${DSP_RESET_SECRETS:-no}" == "yes" ]]; then
    for f in postgres_password sonarqube_admin_password worker_secret worker_secret_sha256 scanner.env; do
        if [[ -f "$DSP_SECRETS/$f" ]]; then
            rm -f -- "$DSP_SECRETS/$f"
            info "removed deploy/secrets/$f"
        fi
    done
fi

left="$(docker volume ls -q --filter "label=com.docker.compose.project=$DSP_PROJECT")"
[[ -z "$left" ]] || die "volumes still present: $left"
[[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$DSP_PROJECT")" ]] \
    || die "containers still present"
[[ -z "$(docker network ls -q --filter "label=com.docker.compose.project=$DSP_PROJECT")" ]] \
    || die "networks still present"
ok "reset complete: no dsp containers, networks or volumes remain (run 'make up' to start fresh)"
