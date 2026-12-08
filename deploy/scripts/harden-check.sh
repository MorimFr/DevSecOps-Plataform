#!/usr/bin/env bash
# ST-HARD-01 (hardening assertions per service) and ST-HARD-02 (published ports / host listeners).
# Reads `docker inspect` of the running dsp containers. Exit 1 if any assertion fails.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

failures=0
check() {  # check <description> <condition-result 0|1>
    if [[ "$2" == "0" ]]; then ok "$1"; else fail "$1"; failures=$((failures + 1)); fi
}
t() { "$@" && echo 0 || echo 1; }

P="$DSP_PROJECT"
declare -A EXPECTED_NETS=(
    [frontend]="${P}_edge ${P}_public ${P}_sonar-ui"
    [backend]="${P}_core ${P}_edge ${P}_egress"
    [scanner]="${P}_core"
    [sonarqube]="${P}_core ${P}_db ${P}_sonar-ui"
    [postgres]="${P}_db"
)
declare -A EXPECTED_RO=([frontend]=true [backend]=true [scanner]=true [sonarqube]=true [postgres]=true)

# shellcheck disable=SC2016  # Go template for docker inspect, not a shell expansion
FMT='{{.Config.User}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.SecurityOpt}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Memory}}|{{.HostConfig.MemorySwap}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{range .Mounts}}{{.Source}};{{end}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}|{{json .HostConfig.Ulimits}}|{{json .HostConfig.Devices}}|{{json .HostConfig.PortBindings}}'

info "ST-HARD-01: container hardening"
for svc in frontend backend scanner sonarqube postgres; do
    id="$(cid "$svc")"
    if [[ -z "$id" ]]; then
        check "$svc: running" 1
        continue
    fi
    IFS='|' read -r user capdrop capadd secopt ro mem swap cpus pids priv netmode pidmode ipcmode mounts nets ulimits devices ports \
        <<<"$(docker inspect --format "$FMT" "$id")"
    # Effective UID as seen inside the container.
    uid="$(docker exec "$id" sh -c 'id -u' 2>/dev/null || echo '?')"
    nets_sorted="$(tr ' ' '\n' <<<"$nets" | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')"

    check "$svc: non-root (configured '$user', effective uid $uid)" "$(t test "$uid" != "0" -a "$uid" != "?")"
    check "$svc: cap_drop ALL" "$(t grep -q '"ALL"' <<<"$capdrop")"
    check "$svc: no cap_add" "$(t test "$capadd" = "null" -o "$capadd" = "[]")"
    check "$svc: no-new-privileges" "$(t grep -q 'no-new-privileges:true' <<<"$secopt")"
    check "$svc: read-only root filesystem = ${EXPECTED_RO[$svc]}" "$(t test "$ro" = "${EXPECTED_RO[$svc]}")"
    check "$svc: memory limit set and memswap == mem ($((mem / 1048576)) MiB)" "$(t test "$mem" -gt 0 -a "$mem" = "$swap")"
    check "$svc: CPU limit ($cpus nano-CPUs)" "$(t test "$cpus" -gt 0)"
    check "$svc: PID limit ($pids)" "$(t test "${pids:-0}" -gt 0)"
    check "$svc: not privileged" "$(t test "$priv" = "false")"
    check "$svc: no host network/PID/IPC namespace" \
        "$(t test "$netmode" != "host" -a "$pidmode" != "host" -a "$ipcmode" != "host")"
    check "$svc: no Docker socket mounted" "$(t test "${mounts/docker.sock/}" = "$mounts")"
    check "$svc: no devices" "$(t test "$devices" = "null" -o "$devices" = "[]")"
    # JSON key order differs between Docker versions: isolate the "core" object, then check both limits.
    core_ulimit="$(sed 's/},{/}\n{/g' <<<"$ulimits" | grep '"Name":"core"' || true)"
    check "$svc: core dumps disabled (ulimit core 0, got ${core_ulimit:-none})" \
        "$(t test -n "$core_ulimit" -a "${core_ulimit/\"Hard\":0/}" != "$core_ulimit" -a "${core_ulimit/\"Soft\":0/}" != "$core_ulimit")"
    check "$svc: networks exactly [${EXPECTED_NETS[$svc]}] (got [$nets_sorted])" \
        "$(t test "$nets_sorted" = "${EXPECTED_NETS[$svc]}")"
    if [[ "$svc" == "frontend" ]]; then
        check "$svc: publishes only 127.0.0.1:${DSP_PUBLIC_PORT}->8080" \
            "$(t test "$ports" = "{\"8080/tcp\":[{\"HostIp\":\"127.0.0.1\",\"HostPort\":\"${DSP_PUBLIC_PORT}\"}]}")"
    else
        check "$svc: publishes no port" "$(t test "$ports" = "{}" -o "$ports" = "null")"
    fi
done

info "ST-HARD-02: host listeners for the platform"
published="$(docker ps --filter "label=com.docker.compose.project=$DSP_PROJECT" --format '{{.Ports}}' | tr ',' '\n' | grep -- '->' | sed 's/^ *//' | sort -u)"
check "only one published binding: 127.0.0.1:${DSP_PUBLIC_PORT}->8080/tcp (got: ${published//$'\n'/; })" \
    "$(t test "$published" = "127.0.0.1:${DSP_PUBLIC_PORT}->8080/tcp")"

if command -v ss >/dev/null 2>&1; then
    listeners="$(ss -Hltn "sport = :$DSP_PUBLIC_PORT" | awk '{print $4}')"
else
    listeners="$(netstat -an 2>/dev/null | awk -v p=":$DSP_PUBLIC_PORT" '$0 ~ /LISTEN/ && $2 ~ p"$" {print $2}')"
fi
listeners="$(sort -u <<<"$listeners" | sed '/^$/d')"
non_loopback="$(grep -vE '^(127\.0\.0\.1|\[::1\]):' <<<"$listeners" || true)"
check "host listener on port $DSP_PUBLIC_PORT is loopback only (got: ${listeners//$'\n'/; })" \
    "$(t test -n "$listeners" -a -z "$non_loopback")"
for p in 8000 3128 8080 8081 9000 5432; do
    [[ "$p" == "$DSP_PUBLIC_PORT" ]] && continue
    hits="$(docker ps --filter "label=com.docker.compose.project=$DSP_PROJECT" --filter "publish=$p" -q)"
    check "internal port $p not published" "$(t test -z "$hits")"
done

if (( failures > 0 )); then
    fail "$failures hardening assertion(s) failed"
    exit 1
fi
ok "ST-HARD-01 and ST-HARD-02 passed"
