#!/usr/bin/env bash
# Phase 01 correction 1.1: fail-closed SonarQube startup gate, exercised on a FRESH installation.
#
# Runs a separate Compose project (default `dspgate`, its own volumes, port 3101) so the regular
# `dsp` installation and its data are never touched; everything this script creates is removed at
# the end (`down --volumes` of that project only). It also exercises the DSP_PUBLIC_PORT override.
#
# Invariant sampled about once per second during every scenario:
#   never  [published http://sonar.localhost:<port>/sonarqube/ answers 200]
#          while  [SonarQube accepts admin:admin]
# plus per-scenario expectations (closed while unverified, reopened after verification).
#
# Scenarios: direct `docker compose up -d` (no make, no wait) on empty volumes; SonarQube
# container restart; backend restart; bootstrap interrupted (backend killed as SonarQube first
# becomes UP, fresh volumes again); configuration failure (admin password drifted) and recovery;
# Docker restart simulated by killing and starting every container of the project.
#
# Usage: bash deploy/tests/gate_check.sh            (needs built images: `make up` or `dc build`)
set -uo pipefail
export DSP_PROJECT="${DSP_GATE_PROJECT:-dspgate}"
export DSP_PUBLIC_PORT="${DSP_GATE_PORT:-3101}"
# shellcheck source=../scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/lib.sh"
require_docker
[[ "$DSP_PROJECT" != "dsp" ]] || die "refusing to run the gate check on the main 'dsp' project"
secrets_present || bash "$DSP_DEPLOY/scripts/bootstrap.sh" >/dev/null

BASE="http://127.0.0.1:${DSP_PUBLIC_PORT}"
SBASE="http://sonar.localhost:${DSP_PUBLIC_PORT}"  # ADR-028 option C
SRES=(--resolve "sonar.localhost:${DSP_PUBLIC_PORT}:127.0.0.1")
failures=0
violations=0
check() {  # check <description> <0|1>
    if [[ "$2" == 1 ]]; then ok "$1"; else fail "$1"; failures=$((failures + 1)); fi
}

published() {
    curl -s -o "$DSP_NULL" -w '%{http_code}' --max-time 4 "${SRES[@]}" "$SBASE/sonarqube/api/system/status" 2>/dev/null || echo 000
}
default_admin() {  # true | false | down (SonarQube's own view, from inside its container)
    local c out
    c="$(cid sonarqube)"
    [[ -n "$c" ]] || { echo down; return; }
    out="$(docker exec "$c" curl -s --max-time 3 -u admin:admin \
        http://127.0.0.1:9000/sonarqube/api/authentication/validate 2>/dev/null)"
    case "$out" in *'"valid":true'*) echo true ;; *'"valid":false'*) echo false ;; *) echo down ;; esac
}

# sample_until <label> <timeout-s> <stop-condition: open|closed|never>
# Records every (published, default-admin) pair, counts invariant violations, returns 0 when the
# stop condition is met (open = published 200; closed = published 503).
SEEN=""
sample_until() {
    local label="$1" timeout="$2" until="$3" start pub def n=0
    start=$(date +%s)
    SEEN=""
    while (( $(date +%s) - start < timeout )); do
        pub="$(published)"; def="$(default_admin)"; n=$((n + 1))
        SEEN+="$pub/$def "
        if [[ "$pub" == 200 && "$def" == true ]]; then
            violations=$((violations + 1))
            fail "$label: INVARIANT VIOLATED: /sonarqube/ open while admin:admin is valid"
        fi
        if [[ "$until" == open && "$pub" == 200 ]] || [[ "$until" == closed && "$pub" == 503 ]]; then
            dim "  $label: $n samples in $(( $(date +%s) - start ))s; last: ${SEEN: -60}"
            return 0
        fi
        sleep 1
    done
    dim "  $label: $n samples in ${timeout}s (stop condition '$until' not met); last: ${SEEN: -60}"
    [[ "$until" == never ]]
}
summary_of() { tr ' ' '\n' <<<"$SEEN" | sed '/^$/d' | sort | uniq -c | tr '\n' ';' | tr -s ' '; }

sonar_set_password() {  # sonar_set_password <old> <new>, as admin, from inside SonarQube
    docker exec "$(cid sonarqube)" curl -s -o /dev/null -w '%{http_code}' --max-time 10 -u "admin:$1" \
        -X POST --data-urlencode login=admin --data-urlencode "previousPassword=$1" \
        --data-urlencode "password=$2" http://127.0.0.1:9000/sonarqube/api/users/change_password
}

cleanup() {
    info "Cleanup: removing project '$DSP_PROJECT' (its containers, networks and volumes only)"
    dc down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || true
}
trap cleanup EXIT

[[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$DSP_PROJECT")" ]] \
    || die "project '$DSP_PROJECT' already exists; remove it first"
if curl -s -o "$DSP_NULL" --max-time 2 "$BASE/" 2>/dev/null; then
    die "port $DSP_PUBLIC_PORT is already in use"
fi

# ---- S1: direct `docker compose up -d` on empty volumes --------------------------------------
info "S1: plain 'docker compose up -d' on empty volumes (no make, no --wait), port $DSP_PUBLIC_PORT"
dc up -d >/dev/null 2>&1 || die "compose up failed"
sample_until "S1 first start" 600 open
s1=$?
info "  samples (published/default-admin): $(summary_of)"
check "S1: gate opened after the backend's verification" "$([[ $s1 == 0 ]] && echo 1 || echo 0)"
check "S1: the gate was closed (503) while SonarQube started" "$(grep -q '503/' <<<"$SEEN" && echo 1 || echo 0)"
check "S1: default admin:admin rejected once open" "$([[ "$(default_admin)" == false ]] && echo 1 || echo 0)"

info "S1b: DSP_PUBLIC_PORT override (${DSP_PUBLIC_PORT}) is consistent"
cfg="$(curl -s --max-time 5 "$BASE/api/config")"
check "/api/config public_origin = http://127.0.0.1:${DSP_PUBLIC_PORT}" \
    "$(grep -q "\"public_origin\":\"http://127.0.0.1:${DSP_PUBLIC_PORT}\"" <<<"$cfg" && echo 1 || echo 0)"
check "OAuth redirect URIs use port ${DSP_PUBLIC_PORT}" \
    "$(grep -q "\"github\":\"http://127.0.0.1:${DSP_PUBLIC_PORT}/api/providers/github/callback\"" <<<"$cfg" && echo 1 || echo 0)"
code="$(curl -s -o "$DSP_NULL" -w '%{http_code}' --max-time 5 -H 'Host: 127.0.0.1:3000' "$BASE/")"
check "Host 127.0.0.1:3000 refused on a ${DSP_PUBLIC_PORT} installation ($code)" "$([[ "$code" == 400 ]] && echo 1 || echo 0)"
check "/api/config sonarqube_url = $SBASE/sonarqube/" \
    "$(grep -q "\"sonarqube_url\":\"$SBASE/sonarqube/\"" <<<"$cfg" && echo 1 || echo 0)"
redir="$(curl -s -o "$DSP_NULL" -w '%{redirect_url}' --max-time 5 "$BASE/sonarqube/")"
check "platform /sonarqube/ redirects to the port-${DSP_PUBLIC_PORT} SonarQube origin ($redir)" \
    "$([[ "$redir" == "$SBASE/sonarqube/" ]] && echo 1 || echo 0)"
code="$(curl -s -o "$DSP_NULL" -w '%{http_code}' --max-time 5 -H 'Host: sonar.localhost:3000' "$BASE/sonarqube/")"
check "Host sonar.localhost:3000 refused on a ${DSP_PUBLIC_PORT} installation ($code)" "$([[ "$code" == 400 ]] && echo 1 || echo 0)"
published_ports="$(docker port "$(cid frontend)" 2>/dev/null | tr '\n' ' ')"
check "only 127.0.0.1:${DSP_PUBLIC_PORT} published ($published_ports)" \
    "$([[ "$published_ports" == "8080/tcp -> 127.0.0.1:${DSP_PUBLIC_PORT} " ]] && echo 1 || echo 0)"

# ---- S2: SonarQube container restart ---------------------------------------------------------
info "S2: SonarQube container restart"
docker restart -t 30 "$(cid sonarqube)" >/dev/null
sample_until "S2 closed" 60 closed; s2c=$?
sample_until "S2 reopen" 420 open; s2o=$?
check "S2: gate closed during the restart" "$([[ $s2c == 0 ]] && echo 1 || echo 0)"
check "S2: gate reopened after re-verification" "$([[ $s2o == 0 ]] && echo 1 || echo 0)"

# ---- S3: backend restart ---------------------------------------------------------------------
info "S3: backend restart (gate state is in memory)"
docker restart -t 10 "$(cid backend)" >/dev/null
sample_until "S3 closed" 30 closed; s3c=$?
sample_until "S3 reopen" 180 open; s3o=$?
check "S3: gate closed while the backend restarted" "$([[ $s3c == 0 ]] && echo 1 || echo 0)"
check "S3: gate reopened after the new backend verified SonarQube" "$([[ $s3o == 0 ]] && echo 1 || echo 0)"

# ---- S4: configuration failure (admin password drift) ------------------------------------------
info "S4: configuration failure: SonarQube admin password no longer matches the secret"
configured="$(cat "$DSP_SECRETS/sonarqube_admin_password")"
drift="Drift!$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')Z9"
code="$(sonar_set_password "$configured" "$drift")"
check "S4: password drifted inside SonarQube (HTTP $code)" "$([[ "$code" == 204 ]] && echo 1 || echo 0)"
docker restart -t 30 "$(cid sonarqube)" >/dev/null
sample_until "S4 closed" 60 closed >/dev/null
sample_until "S4 stays closed" 240 never; s4=$?
info "  samples: $(summary_of)"
check "S4: gate never opened while verification fails" "$([[ $s4 == 0 ]] && ! grep -q '200/' <<<"$SEEN" && echo 1 || echo 0)"
check "S4: backend reports the verification failure" \
    "$(grep -q 'sonarqube verification failed' <<<"$(docker logs --since 5m "$(cid backend)" 2>&1)" && echo 1 || echo 0)"
check "S4: logs carry no password" \
    "$(grep -qF -e "$drift" -e "$configured" <<<"$(docker logs "$(cid backend)" 2>&1)" && echo 0 || echo 1)"
code="$(sonar_set_password "$drift" "$configured")"
check "S4: password restored (HTTP $code)" "$([[ "$code" == 204 ]] && echo 1 || echo 0)"
sample_until "S4 recovery" 120 open; s4r=$?
check "S4: gate reopened after recovery (retry backoff)" "$([[ $s4r == 0 ]] && echo 1 || echo 0)"

# ---- S5: Docker restart (simulated: every container killed, then started) ----------------------
info "S5: Docker restart simulated (kill + start of every container of the project)"
dc kill >/dev/null 2>&1
dc start >/dev/null 2>&1
sample_until "S5 reopen" 600 open; s5=$?
info "  samples: $(summary_of)"
check "S5: gate closed after the restart, reopened only after verification" \
    "$([[ $s5 == 0 ]] && grep -qE '(503|000)/' <<<"$SEEN" && echo 1 || echo 0)"

# ---- S6: bootstrap interrupted on a fresh installation -----------------------------------------
info "S6: fresh volumes again; backend killed as SonarQube first reports UP (bootstrap window)"
dc down --volumes --timeout 30 >/dev/null 2>&1
dc up -d >/dev/null 2>&1
start=$(date +%s)
while (( $(date +%s) - start < 600 )); do
    c="$(cid sonarqube)"
    if [[ -n "$c" ]] && grep -q '"status":"UP"' <<<"$(docker exec "$c" curl -s --max-time 2         http://127.0.0.1:9000/sonarqube/api/system/status 2>/dev/null)"; then
        docker kill "$(cid backend)" >/dev/null
        killed_with="$(default_admin)"
        break
    fi
    sleep 0.5
done
dim "  backend killed; SonarQube default admin at that moment: ${killed_with:-unknown}"
pub_now="$(published)"
check "S6: gate closed with the backend down ($pub_now)" "$([[ "$pub_now" == 503 ]] && echo 1 || echo 0)"
docker start "$(dc ps -aq backend)" >/dev/null
sample_until "S6 recovery" 300 open; s6=$?
info "  samples: $(summary_of)"
check "S6: gate opened only after the restarted backend completed the bootstrap" "$([[ $s6 == 0 ]] && echo 1 || echo 0)"
check "S6: default admin:admin rejected afterwards" "$([[ "$(default_admin)" == false ]] && echo 1 || echo 0)"

check "invariant held in every sample (never open while admin:admin valid)" "$([[ $violations == 0 ]] && echo 1 || echo 0)"
if (( failures > 0 )); then
    fail "$failures gate assertion(s) failed"
    exit 1
fi
ok "fail-closed startup gate checks passed"
