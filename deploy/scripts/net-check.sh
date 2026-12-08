#!/usr/bin/env bash
# Network isolation and internal communication checks (Phase 01 + Phase 02 corrections):
#   ST-NET-01  scanner has no direct egress (TCP to public IPs, external DNS)
#   ST-SQ-05   SonarQube has no egress; reachable only via the frontend proxy and `core`
#   matrix     allowed and forbidden service-to-service paths (ARCHITECTURE section 3.2)
#   ST-NET-11  scanner and SonarQube cannot use the browser API, whatever headers they forge
#   worker     worker API: backend identity + bearer verifier; no secret in the scanner (1.2)
#   H-01       SonarQube under /sonarqube behind nginx; read-only proxy hardening (1.4)
#   ADR-028    SonarQube on its own origin sonar.localhost:<port>; vhost separation, no CORS
#   ST-WEB-01/08 (partial) Host allowlist, headers and body limits at nginx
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
# nginx listens only on its `public` address: SonarQube cannot relay through it (T-25).
pass_if "sonarqube -> frontend:8080 over sonar-ui refused" fail "$(bash_tcp "$SONAR" frontend 8080)"
pass_if "backend -> frontend:8080 over edge refused" fail "$(py_tcp "$BACK" frontend 8080)"

# --- ST-NET-11 ------------------------------------------------------------------------------
info "ST-NET-11: browser API refused to the scanner and SonarQube (forged headers)"
ORIGIN="http://127.0.0.1:${DSP_PUBLIC_PORT}"
forged_py() {  # forged_py <container> <method> <path> -> status
    docker exec "$1" python -c "
import http.client
c = http.client.HTTPConnection('backend', 8000, timeout=5)
h = {'Host': '127.0.0.1:${DSP_PUBLIC_PORT}', 'Origin': '$ORIGIN', 'Sec-Fetch-Site': 'same-origin',
     'X-DSP-Request': '1', 'Content-Type': 'application/json', 'X-Forwarded-For': '10.0.0.1'}
c.request('$2', '$3', body=b'{}' if '$2' == 'POST' else None, headers=h)
print(c.getresponse().status)" 2>/dev/null || echo error
}
forged_curl() {  # SonarQube image: curl
    docker exec "$1" curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X "$2" \
        -H "Host: 127.0.0.1:${DSP_PUBLIC_PORT}" -H "Origin: $ORIGIN" -H 'Sec-Fetch-Site: same-origin' \
        -H 'X-DSP-Request: 1' -H 'Content-Type: application/json' -H 'X-Forwarded-For: 10.0.0.1' \
        ${4:+--data "$4"} "http://backend:8000$3" 2>/dev/null || echo error
}
for spec in "GET /api/health" "GET /api/status" "GET /api/analyses" "GET /api/config" \
    "POST /api/analyses" "POST /api/uploads" "GET /internal/sonar-gate"; do
    read -r m path <<<"$spec"
    code="$(forged_py "$SCAN" "$m" "$path")"
    pass_if "scanner $m $path with forged headers -> 403 ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
    code="$(forged_curl "$SONAR" "$m" "$path" "$([[ "$m" == POST ]] && echo '{}')")"
    pass_if "sonarqube $m $path with forged headers -> 403 ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
done
code="$(forged_py "$SCAN" GET /livez)"
pass_if "scanner GET /livez (loopback only) -> 403 ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
code="$(forged_py "$SCAN" GET /docs)"
pass_if "scanner GET /docs (unknown path) -> 404 ($code)" ok "$([[ "$code" == 404 ]] && echo ok || echo fail)"

# --- egress gateway, outside any window (ST-NET-07/08) ----------------------------------------
# In-window cases (token, SSRF matrix, rebinding, allowlists) are covered by the gateway unit tests
# against the real listener; the acquisition window itself by deploy/tests/engine_check.py.
info "Egress gateway (backend:3128) outside acquisition windows"
gw_py() {  # gw_py <container> <request-line> -> status code of the gateway reply
    docker exec "$1" python -c "
import socket
s = socket.create_connection(('backend', 3128), timeout=5)
s.sendall(b'$2\r\nHost: x\r\n\r\n')
print((s.recv(256).split(b' ') + [b'', b''])[1].decode() or 'closed')" 2>/dev/null || echo error
}
code="$(gw_py "$SCAN" "CONNECT github.com:443 HTTP/1.1")"
pass_if "ST-NET-06: scanner CONNECT with no open window -> 403 ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
code="$(gw_py "$SCAN" "GET http://example.com/ HTTP/1.1")"
pass_if "ST-NET-08: absolute-URI GET (generic proxy use) -> 405 ($code)" ok "$([[ "$code" == 405 ]] && echo ok || echo fail)"
code="$(gw_py "$SCAN" "POST http://example.com/ HTTP/1.1")"
pass_if "ST-NET-08: POST through the gateway -> 405 ($code)" ok "$([[ "$code" == 405 ]] && echo ok || echo fail)"
# The gateway answers a refused peer at once and closes: the probe ignores SIGPIPE, so a request
# written after that close cannot kill it (rc 141 aborted this script once) before the 403 is read.
code="$(docker exec "$SONAR" bash -c "trap '' PIPE; exec 3<>/dev/tcp/backend/3128 || exit 0; printf 'CONNECT github.com:443 HTTP/1.1\r\n\r\n' >&3 2>/dev/null; timeout 5 head -c 12 <&3" 2>/dev/null | cut -d' ' -f2)" || true
pass_if "ST-NET-07: SonarQube -> gateway refused (peer) ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
code="$(docker exec "$FRONT" sh -c "printf 'CONNECT github.com:443 HTTP/1.1\r\n\r\n' | nc -w 5 backend 3128 | head -c 12" 2>/dev/null | cut -d' ' -f2)" || true
pass_if "ST-NET-07: frontend -> gateway refused (peer) ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"

# --- worker API and secret isolation (correction 1.2) ---------------------------------------
info "Worker API: backend identity and bearer verifier"
worker_auth="$(docker exec "$BACK" python -c "
import http.client, pathlib
secret = pathlib.Path('/run/secrets/worker_secret').read_text().strip()
def get(headers):
    c = http.client.HTTPConnection('scanner', 8080, timeout=5)
    c.request('GET', '/health', headers=headers)
    return c.getresponse().status
print(get({}), get({'Authorization': 'Bearer wrong'}), get({'Authorization': 'Bearer ' + secret}))
" 2>/dev/null || echo error)"
pass_if "backend -> scanner /health: 401 without secret, 401 wrong, 200 with the secret ($worker_auth)" \
    ok "$([[ "$worker_auth" == "401 401 200" ]] && echo ok || echo fail)"
secret_value="$(cat "$DSP_SECRETS/worker_secret")"
sonar_worker="$(docker exec "$SONAR" curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    -H "Authorization: Bearer $secret_value" http://scanner:8080/health 2>/dev/null || echo error)"
pass_if "sonarqube -> scanner /health even with the right secret -> 403 ($sonar_worker)" ok \
    "$([[ "$sonar_worker" == 403 ]] && echo ok || echo fail)"
scan_self="$(docker exec "$SCAN" python -c "
import http.client, socket
ip = socket.gethostbyname('scanner')
c = http.client.HTTPConnection(ip, 8080, timeout=5); c.request('GET', '/health')
print(c.getresponse().status)" 2>/dev/null || echo error)"
pass_if "scanner process -> its own worker API over core -> 403 ($scan_self)" ok "$([[ "$scan_self" == 403 ]] && echo ok || echo fail)"

info "Worker secret isolation inside the scanner"
pass_if "scanner has no /run/secrets/worker_secret" ok "$(docker exec "$SCAN" sh -c 'test -e /run/secrets/worker_secret && echo fail || echo ok')"
verifier_in="$(docker exec "$SCAN" cat /run/secrets/worker_secret_sha256 2>/dev/null || true)"
pass_if "scanner holds only the SHA-256 verifier" ok "$([[ "$verifier_in" =~ ^[0-9a-f]{64}$ && "$verifier_in" != "$secret_value" ]] && echo ok || echo fail)"
# Reads all of stdin (grep -c, not -q): with pipefail an early exit could turn a hit into a pass.
grep_secret() { [[ "$(grep -cF -- "$secret_value" || true)" == 0 ]] && echo ok || echo fail; }
pass_if "scanner container metadata (docker inspect) carries no secret" ok "$(docker inspect "$SCAN" | grep_secret)"
pass_if "scanner exec environment carries no secret" ok "$(docker exec "$SCAN" env | grep_secret)"
pass_if "scanner filesystem (/run, /tmp, /workspaces, /opt/dsp, /etc) carries no secret" ok \
    "$([[ -z "$(docker exec "$SCAN" sh -c 'grep -rlF -- "$0" /run /tmp /workspaces /opt/dsp /etc 2>/dev/null | head -n1' "$secret_value")" ]] && echo ok || echo fail)"
environ_read="$(docker exec "$SCAN" python -c "
try:
    open('/proc/1/environ','rb').read(); print('readable')
except PermissionError:
    print('denied')" 2>/dev/null || echo error)"
pass_if "same-UID process cannot read the worker's /proc/1/environ (non-dumpable)" ok "$([[ "$environ_read" == "denied" ]] && echo ok || echo fail)"
mem_read="$(docker exec "$SCAN" python -c "
try:
    open('/proc/1/mem','rb').read(1); print('readable')
except OSError:
    print('denied')" 2>/dev/null || echo error)"
pass_if "same-UID process cannot read the worker's /proc/1/mem" ok "$([[ "$mem_read" == "denied" ]] && echo ok || echo fail)"
cmdline_leak="$(docker exec "$SCAN" sh -c 'cat /proc/1/cmdline | tr "\0" " "' 2>/dev/null)"
pass_if "worker command line carries no secret" ok "$(grep_secret <<<"$cmdline_leak")"
pass_if "backend container metadata carries no secret" ok "$(docker inspect "$BACK" | grep_secret)"

# --- H-01, ADR-028 option C: SonarQube on its own origin (sonar.localhost:<port>) ---------------
# curl is pointed at the loopback for sonar.localhost explicitly (browsers do it themselves:
# RFC 6761 section 6.3; H-29 is checked in real browsers by browser-check).
SBASE="http://sonar.localhost:${DSP_PUBLIC_PORT}"
SRES=(--resolve "sonar.localhost:${DSP_PUBLIC_PORT}:127.0.0.1")
info "H-01 / ADR-028: SonarQube under /sonarqube on the sonar.localhost origin"
pass_if "GET $SBASE/sonarqube/api/system/status = UP" ok \
    "$(curl -s --max-time 10 "${SRES[@]}" "$SBASE/sonarqube/api/system/status" | grep -q '"status":"UP"' && echo ok || echo fail)"
redir="$(curl -s -o "$DSP_NULL" -w '%{http_code} %{redirect_url}' --max-time 10 "${SRES[@]}" "$SBASE/")"
pass_if "sonar origin / -> 302 /sonarqube/ ($redir)" ok "$([[ "$redir" == 302\ */sonarqube/ ]] && echo ok || echo fail)"
redir="$(curl -s -o "$DSP_NULL" -w '%{http_code} %{redirect_url}' --max-time 10 "${SRES[@]}" "$SBASE/sonarqube")"
pass_if "sonar origin /sonarqube -> 301 /sonarqube/ ($redir)" ok "$([[ "$redir" == 301\ */sonarqube/ ]] && echo ok || echo fail)"
html="$(curl -s --max-time 10 "${SRES[@]}" "$SBASE/sonarqube/")"
pass_if "sonar origin /sonarqube/ returns the SonarQube web app" ok "$([[ -n "$html" ]] && grep -qi 'sonarqube' <<<"$html" && echo ok || echo fail)"
assets="$(grep -oE '(src|href)="[^"]+\.(js|css)"' <<<"$html" | sed -E 's/^(src|href)="//; s/"$//' | sort -u)"
bad_assets="$(grep -vE '^/sonarqube/' <<<"$assets" | sed '/^$/d' || true)"
pass_if "all SonarQube page assets are under /sonarqube/ ($(wc -l <<<"$assets" | tr -d ' ') assets)" ok \
    "$([[ -n "$assets" && -z "$bad_assets" ]] && echo ok || echo fail)"
asset_fail=0
while read -r a; do
    [[ -z "$a" ]] && continue
    [[ "$(http_code "$SBASE$a" "${SRES[@]}")" == "200" ]] || asset_fail=$((asset_fail + 1))
done <<<"$assets"
pass_if "every referenced SonarQube asset loads (HTTP 200)" ok "$([[ $asset_fail -eq 0 ]] && echo ok || echo fail)"
anon="$(http_code "$SBASE/sonarqube/api/system/info" "${SRES[@]}")"
pass_if "anonymous /sonarqube/api/system/info refused ($anon)" ok "$([[ "$anon" == 401 || "$anon" == 403 ]] && echo ok || echo fail)"

info "ADR-028: the two virtual hosts do not serve each other's content"
for p in /sonarqube /sonarqube/ /sonarqube/api/system/status /sonarqube/dashboard?id=x; do
    out="$(curl -s -o "$DSP_NULL" -w '%{http_code} %{redirect_url}' --max-time 10 "$BASE$p")"
    pass_if "platform $p -> 302 $SBASE/sonarqube/ ($out)" ok \
        "$([[ "$out" == "302 $SBASE/sonarqube/" ]] && echo ok || echo fail)"
done
for p in /api/health /api/config /api/status /api/analyses /index.html /assets/x.js /_dsp/sonar-gate /internal/sonar-gate; do
    code="$(http_code "$SBASE$p" "${SRES[@]}")"
    pass_if "sonar origin $p not served ($code)" ok "$([[ "$code" == 404 ]] && echo ok || echo fail)"
done
code="$(http_code "$SBASE/api/analyses" "${SRES[@]}" -X POST -H 'Content-Type: application/json' \
    -H "Origin: $SBASE" -H 'X-DSP-Request: 1' --data '{}')"
pass_if "sonar origin POST /api/analyses never reaches the backend ($code)" ok "$([[ "$code" == 404 ]] && echo ok || echo fail)"
code="$(http_code "$BASE/api/config" -H "Host: sonar.localhost:${DSP_PUBLIC_PORT}")"
pass_if "Host sonar.localhost on /api/config -> 404 (sonar vhost, no API)" ok "$([[ "$code" == 404 ]] && echo ok || echo fail)"
code="$(http_code "$BASE/api/analyses" -X POST -H 'Content-Type: application/json' -H "Origin: $SBASE" \
    -H 'X-DSP-Request: 1' -H 'Sec-Fetch-Site: same-site' --data '{}')"
pass_if "platform JSON write with Origin $SBASE refused ($code)" ok "$([[ "$code" == 403 ]] && echo ok || echo fail)"
code="$(http_code "$SBASE/sonarqube/" "${SRES[@]}" -H "Host: sonar.localhost")"
pass_if "Host sonar.localhost without the port -> 400 ($code)" ok "$([[ "$code" == 400 ]] && echo ok || echo fail)"
code="$(http_code "$SBASE/sonarqube/" "${SRES[@]}" -H "Host: sonar.localhost:1")"
pass_if "Host sonar.localhost with another port -> 400 ($code)" ok "$([[ "$code" == 400 ]] && echo ok || echo fail)"
code="$(http_code "$BASE/" --request-target "$SBASE/sonarqube/api/system/status")"
pass_if "absolute-form sonar target with platform Host -> 400 ($code)" ok "$([[ "$code" == 400 ]] && echo ok || echo fail)"
code="$(http_code "$SBASE/" "${SRES[@]}" --request-target "$BASE/api/health")"
pass_if "absolute-form platform target with sonar Host -> 400 ($code)" ok "$([[ "$code" == 400 ]] && echo ok || echo fail)"

info "SonarQube proxy hardening (correction 1.4: anonymous, read-only, no credentials)"
for p in sessions/new api/authentication/login oauth2/callback/github account admin/users api/user_tokens/search api/users/search api/users/current/x api/permissions/groups api/v2/users-management/users api/v2/authorizations/groups; do
    code="$(http_code "$SBASE/sonarqube/$p" "${SRES[@]}")"
    pass_if "/sonarqube/$p not served ($code)" ok "$([[ "$code" == 404 ]] && echo ok || echo fail)"
done
cur="$(curl -s --max-time 10 "${SRES[@]}" "$SBASE/sonarqube/api/users/current")"
pass_if "/sonarqube/api/users/current served anonymously (the UI needs it)" ok     "$(grep -q '"isLoggedIn":false' <<<"$cur" && echo ok || echo fail)"
code="$(http_code "$SBASE/sonarqube/api/projects/create" "${SRES[@]}" -X POST -d 'name=x&project=x')"
pass_if "POST through /sonarqube/ -> 405 ($code)" ok "$([[ "$code" == 405 ]] && echo ok || echo fail)"
admin_pw="$(cat "$DSP_SECRETS/sonarqube_admin_password")"
code="$(http_code "$SBASE/sonarqube/api/system/info" "${SRES[@]}" -u "admin:$admin_pw")"
pass_if "Authorization header stripped (admin credentials via the proxy -> refused, $code)" ok \
    "$([[ "$code" == 401 || "$code" == 403 ]] && echo ok || echo fail)"
sq_hdrs="$(curl -s -D - -o "$DSP_NULL" --max-time 10 "${SRES[@]}" -H "Origin: $BASE" "$SBASE/sonarqube/" | tr -d '\r')"
sq_api_hdrs="$(curl -s -D - -o "$DSP_NULL" --max-time 10 "${SRES[@]}" -H "Origin: $BASE" "$SBASE/sonarqube/api/system/status" | tr -d '\r')"
pass_if "no Set-Cookie from the sonar origin" ok "$(grep -qi '^set-cookie' <<<"$sq_hdrs$sq_api_hdrs" && echo fail || echo ok)"
pass_if "no Access-Control-Allow-* from the sonar origin (Origin: $BASE)" ok \
    "$(grep -qi '^access-control-allow' <<<"$sq_hdrs$sq_api_hdrs" && echo fail || echo ok)"
pass_if "sonar CSP: connect-src 'self', frame-ancestors 'none'" ok \
    "$(grep -qi "^content-security-policy: connect-src 'self'; form-action 'self'; frame-ancestors 'none'" <<<"$sq_hdrs" && echo ok || echo fail)"
pass_if "sonar COOP same-origin" ok "$(grep -qi '^cross-origin-opener-policy: same-origin$' <<<"$sq_hdrs" && echo ok || echo fail)"
pass_if "sonar CORP same-origin" ok "$(grep -qi '^cross-origin-resource-policy: same-origin$' <<<"$sq_hdrs" && echo ok || echo fail)"
pass_if "sonar Referrer-Policy no-referrer" ok "$(grep -qi '^referrer-policy: no-referrer' <<<"$sq_hdrs" && echo ok || echo fail)"
cfg="$(curl -s --max-time 10 "$BASE/api/config")"
pass_if "/api/config links the SonarQube origin ($SBASE/sonarqube/)" ok \
    "$(grep -q "\"sonarqube_url\":\"$SBASE/sonarqube/\"" <<<"$cfg" && echo ok || echo fail)"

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
nosess="$(curl -s --max-time 10 -X POST -H 'Content-Type: application/json' -H "Origin: $BASE" -H 'X-DSP-Request: 1' \
    -H 'Sec-Fetch-Site: same-origin' --data '{}' "$BASE/api/analyses")"
pass_if "same-origin JSON write without a session refused (Phase 04)" ok "$(grep -q '"session_required"' <<<"$nosess" && echo ok || echo fail)"
big="$(http_code "$BASE/api/analyses" -X POST -H 'Content-Type: application/json' -H "Origin: $BASE" -H 'X-DSP-Request: 1' \
    --data-binary @- < <(head -c 2097152 /dev/zero))"
pass_if "JSON body over 1 MiB refused by nginx ($big)" ok "$([[ "$big" == 413 ]] && echo ok || echo fail)"

if (( failures > 0 )); then
    fail "$failures network/communication assertion(s) failed"
    exit 1
fi
ok "network isolation and communication checks passed"
