#!/usr/bin/env bash
# Network isolation and internal communication checks (Phase 01):
#   ST-NET-01  scanner has no direct egress (TCP to public IPs, external DNS)
#   ST-SQ-05   SonarQube has no egress; reachable only via the frontend proxy and `core`
#   matrix     allowed and forbidden service-to-service paths (ARCHITECTURE section 3.2)
#   H-01       SonarQube under /sonarqube behind nginx
#   ST-WEB-01/08 (partial) Host allowlist and headers at nginx
#   H-23       worker secret not readable by other processes of the scanner UID
# A positive control (backend egress) proves that a refused connection is isolation, not a host
# without internet. Exit 1 if any assertion fails.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

failures=0
pass_if() {  # pass_if <description> <expected:ok|fail> <actual:ok|fail>
    if [[ "$2" == "$3" ]]; then ok "$1"; else fail "$1 (expected $2, got $3)"; failures=$((failures + 1)); fi
}

for svc in frontend backend scanner sonarqube postgres; do
    [[ -n "$(cid "$svc")" ]] || die "service $svc is not running"
done
FRONT="$(cid frontend)"; BACK="$(cid backend)"; SCAN="$(cid scanner)"; SONAR="$(cid sonarqube)"; PG="$(cid postgres)"
BASE="http://127.0.0.1:${DSP_PUBLIC_PORT}"

# --- probes ---------------------------------------------------------------------------------
py_tcp() {  # py_tcp <container> <host> <port> -> ok|fail
    docker exec "$1" python -c "
import socket,sys
try:
    socket.create_connection(('$2', $3), timeout=4).close(); print('ok')
except OSError:
    print('fail')" 2>/dev/null || echo fail
}
py_dns() {  # py_dns <container> <name> -> ok|fail
    docker exec "$1" python -c "
import socket
try:
    socket.getaddrinfo('$2', 443); print('ok')
except OSError:
    print('fail')" 2>/dev/null || echo fail
}
bash_tcp() {  # bash_tcp <container> <host> <port> (sonarqube image has bash)
    docker exec "$1" bash -c "timeout 5 bash -c 'exec 3<>/dev/tcp/$2/$3' 2>/dev/null && echo ok || echo fail" 2>/dev/null || echo fail
}
bash_dns() {
    docker exec "$1" bash -c "getent hosts $2 >/dev/null && echo ok || echo fail" 2>/dev/null || echo fail
}
nc_tcp() {  # busybox (alpine: frontend, postgres)
    docker exec "$1" sh -c "nc -z -w 4 $2 $3 >/dev/null 2>&1 && echo ok || echo fail" 2>/dev/null || echo fail
}
nc_dns() {
    docker exec "$1" sh -c "nslookup $2 >/dev/null 2>&1 && echo ok || echo fail" 2>/dev/null || echo fail
}
http_code() {  # http_code <url> [extra curl args...]
    local url="$1"; shift
    curl -s -o "$DSP_NULL" -w '%{http_code}' --max-time 10 "$@" "$url" || echo 000
}

# --- positive control -------------------------------------------------------------------------
info "Positive control (backend has egress by design)"
control="$(py_tcp "$BACK" 1.1.1.1 443)"
if [[ "$control" != "ok" ]]; then
    die "backend cannot reach 1.1.1.1:443: the host seems offline, isolation results would be inconclusive"
fi
ok "backend -> 1.1.1.1:443 reachable (control)"
pass_if "backend resolves external DNS (control)" ok "$(py_dns "$BACK" example.com)"

# --- ST-NET-01: scanner ---------------------------------------------------------------------
info "ST-NET-01: scanner has no direct egress"
pass_if "scanner -> 1.1.1.1:443 (TCP) refused" fail "$(py_tcp "$SCAN" 1.1.1.1 443)"
pass_if "scanner -> 8.8.8.8:53 (TCP) refused" fail "$(py_tcp "$SCAN" 8.8.8.8 53)"
pass_if "scanner cannot resolve example.com" fail "$(py_dns "$SCAN" example.com)"
pass_if "scanner cannot resolve github.com" fail "$(py_dns "$SCAN" github.com)"
pass_if "scanner cannot resolve host.docker.internal" fail "$(py_dns "$SCAN" host.docker.internal)"

# --- ST-SQ-05 and other services ------------------------------------------------------------
info "ST-SQ-05: SonarQube has no egress"
pass_if "sonarqube -> 1.1.1.1:443 refused" fail "$(bash_tcp "$SONAR" 1.1.1.1 443)"
pass_if "sonarqube cannot resolve example.com" fail "$(bash_dns "$SONAR" example.com)"
pass_if "sonarqube cannot resolve update.sonarsource.com" fail "$(bash_dns "$SONAR" update.sonarsource.com)"
info "PostgreSQL has no egress"
pass_if "postgres -> 1.1.1.1:443 refused" fail "$(nc_tcp "$PG" 1.1.1.1 443)"
pass_if "postgres cannot resolve example.com" fail "$(nc_dns "$PG" example.com)"

info "Frontend egress (ADR-025 proposal / H-26: informational on Docker Desktop)"
front_egress="$(nc_tcp "$FRONT" 1.1.1.1 443)"
if [[ "$front_egress" == "ok" ]]; then
    warn "frontend -> 1.1.1.1:443 reachable: the publish network has a route out on this runtime (see ADR-025, H-26)"
else
    ok "frontend -> 1.1.1.1:443 refused"
fi

# --- internal communication matrix ------------------------------------------------------------
info "Internal communication matrix (ARCHITECTURE section 3.2)"
pass_if "frontend -> backend:8000" ok "$(nc_tcp "$FRONT" backend 8000)"
pass_if "frontend -> sonarqube:9000" ok "$(nc_tcp "$FRONT" sonarqube 9000)"
pass_if "frontend -> scanner:8080 forbidden" fail "$(nc_tcp "$FRONT" scanner 8080)"
pass_if "frontend -> postgres:5432 forbidden" fail "$(nc_tcp "$FRONT" postgres 5432)"
pass_if "backend -> scanner:8080" ok "$(py_tcp "$BACK" scanner 8080)"
pass_if "backend -> sonarqube:9000" ok "$(py_tcp "$BACK" sonarqube 9000)"
pass_if "backend -> postgres:5432 forbidden" fail "$(py_tcp "$BACK" postgres 5432)"
pass_if "scanner -> sonarqube:9000 (report upload path)" ok "$(py_tcp "$SCAN" sonarqube 9000)"
pass_if "scanner -> postgres:5432 forbidden" fail "$(py_tcp "$SCAN" postgres 5432)"
pass_if "scanner -> frontend:8080 forbidden" fail "$(py_tcp "$SCAN" frontend 8080)"
pass_if "sonarqube -> postgres:5432" ok "$(bash_tcp "$SONAR" postgres 5432)"
pass_if "postgres -> backend:8000 forbidden" fail "$(nc_tcp "$PG" backend 8000)"
scan_to_api="$(py_tcp "$SCAN" backend 8000)"
if [[ "$scan_to_api" == "ok" ]]; then
    warn "scanner -> backend:8000 reachable over 'core' (API source restriction planned for Phase 02, see report F-03)"
fi

info "Backend -> scanner worker authentication"
worker_auth="$(docker exec "$BACK" python -c "
import http.client, pathlib
secret = pathlib.Path('/run/secrets/worker_secret').read_text().strip()
def get(headers):
    c = http.client.HTTPConnection('scanner', 8080, timeout=5)
    c.request('GET', '/health', headers=headers)
    return c.getresponse().status
print(get({}), get({'Authorization': 'Bearer wrong'}), get({'Authorization': 'Bearer ' + secret}))
" 2>/dev/null || echo error)"
pass_if "scanner /health: 401 without secret, 401 with a wrong one, 200 with the secret ($worker_auth)" \
    ok "$([[ "$worker_auth" == "401 401 200" ]] && echo ok || echo fail)"

# --- H-23 -----------------------------------------------------------------------------------
info "H-23: worker secret protection inside the scanner"
environ_read="$(docker exec "$SCAN" python -c "
try:
    open('/proc/1/environ','rb').read(); print('readable')
except PermissionError:
    print('denied')" 2>/dev/null || echo error)"
pass_if "same-UID process cannot read the worker's /proc/1/environ" ok "$([[ "$environ_read" == "denied" ]] && echo ok || echo fail)"
cmdline_leak="$(docker exec "$SCAN" sh -c 'cat /proc/1/cmdline | tr "\0" " "' 2>/dev/null)"
pass_if "worker command line carries no secret ($cmdline_leak)" ok "$([[ "$cmdline_leak" != *"$(cut -d= -f2 "$DSP_SECRETS/scanner.env")"* ]] && echo ok || echo fail)"
pass_if "no secret files mounted in the scanner" ok "$(docker exec "$SCAN" sh -c 'test -e /run/secrets && echo fail || echo ok')"

# --- H-01, ST-WEB-01/08 via the published entry point ------------------------------------------
info "H-01: SonarQube under /sonarqube behind nginx"
pass_if "GET /sonarqube/api/system/status = UP" ok \
    "$(curl -s --max-time 10 "$BASE/sonarqube/api/system/status" | grep -q '"status":"UP"' && echo ok || echo fail)"
redir="$(curl -s -o "$DSP_NULL" -w '%{http_code} %{redirect_url}' --max-time 10 "$BASE/sonarqube")"
pass_if "GET /sonarqube redirects to /sonarqube/ ($redir)" ok "$([[ "$redir" == 301\ */sonarqube/ ]] && echo ok || echo fail)"
html="$(curl -s --max-time 10 "$BASE/sonarqube/")"
pass_if "GET /sonarqube/ returns the SonarQube web app" ok "$([[ -n "$html" ]] && grep -qi 'sonarqube' <<<"$html" && echo ok || echo fail)"
assets="$(grep -oE '(src|href)="[^"]+\.(js|css)"' <<<"$html" | sed -E 's/^(src|href)="//; s/"$//' | sort -u)"
bad_assets="$(grep -vE '^/sonarqube/' <<<"$assets" | sed '/^$/d' || true)"
pass_if "all SonarQube page assets are under /sonarqube/ ($(wc -l <<<"$assets" | tr -d ' ') assets)" ok \
    "$([[ -n "$assets" && -z "$bad_assets" ]] && echo ok || echo fail)"
asset_fail=0
while read -r a; do
    [[ -z "$a" ]] && continue
    [[ "$(http_code "$BASE$a")" == "200" ]] || asset_fail=$((asset_fail + 1))
done <<<"$assets"
pass_if "every referenced SonarQube asset loads (HTTP 200)" ok "$([[ $asset_fail -eq 0 ]] && echo ok || echo fail)"
pass_if "SonarQube login page /sonarqube/sessions/new" ok "$([[ "$(http_code "$BASE/sonarqube/sessions/new")" == 200 ]] && echo ok || echo fail)"
anon="$(http_code "$BASE/sonarqube/api/system/info")"
pass_if "anonymous /sonarqube/api/system/info refused ($anon)" ok "$([[ "$anon" == 401 || "$anon" == 403 ]] && echo ok || echo fail)"

info "ST-WEB-01/08 (partial): nginx Host allowlist and headers"
pass_if "Host evil.example -> 400" ok "$([[ "$(http_code "$BASE/" -H 'Host: evil.example')" == 400 ]] && echo ok || echo fail)"
pass_if "Host 127.0.0.1 (no port) -> 400" ok "$([[ "$(http_code "$BASE/api/health" -H 'Host: 127.0.0.1')" == 400 ]] && echo ok || echo fail)"
pass_if "Host localhost:${DSP_PUBLIC_PORT} -> 200" ok "$([[ "$(http_code "$BASE/" -H "Host: localhost:${DSP_PUBLIC_PORT}")" == 200 ]] && echo ok || echo fail)"
hdrs="$(curl -s -D - -o "$DSP_NULL" --max-time 10 "$BASE/" | tr -d '\r')"
for h in "content-security-policy: default-src 'self'" "x-content-type-options: nosniff" "referrer-policy: no-referrer" "cross-origin-opener-policy: same-origin"; do
    pass_if "SPA header: $h" ok "$(grep -qi "^$h" <<<"$hdrs" && echo ok || echo fail)"
done
pass_if "no Server version disclosed" ok "$(grep -qiE '^server: nginx/[0-9]' <<<"$hdrs" && echo fail || echo ok)"
api_hdrs="$(curl -s -D - -o "$DSP_NULL" --max-time 10 "$BASE/api/health" | tr -d '\r')"
pass_if "GET /api/health through nginx = 200" ok "$(head -n1 <<<"$api_hdrs" | grep -q ' 200' && echo ok || echo fail)"
pass_if "API: Cache-Control no-store" ok "$(grep -qi '^cache-control: no-store' <<<"$api_hdrs" && echo ok || echo fail)"
pass_if "API: no Access-Control-Allow-* headers" ok "$(grep -qi '^access-control-allow' <<<"$api_hdrs" && echo fail || echo ok)"
write_code="$(http_code "$BASE/api/health" -X POST -H 'Content-Type: application/json' -H "Origin: http://evil.example" -H 'X-DSP-Request: 1' --data '{}')"
pass_if "cross-origin JSON write refused at the backend ($write_code)" ok "$([[ "$write_code" == 403 ]] && echo ok || echo fail)"

if (( failures > 0 )); then
    fail "$failures network/communication assertion(s) failed"
    exit 1
fi
ok "network isolation and communication checks passed"
