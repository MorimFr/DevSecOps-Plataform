#!/usr/bin/env bash
# ST-DATA-03 / H-03: a container with memswap_limit == mem_limit never swaps its tmpfs pages.
#
# Runs two throw-away containers from the scanner image (no network, same hardening), each
# writing synthetic data into a tmpfs until the memory limit is exceeded, sampling
# /sys/fs/cgroup/memory.swap.* after every chunk:
#   control:  --memory 160m, swap allowed   -> expected: swap.current > 0 (proves the probe works)
#   platform: --memory 160m --memory-swap 160m -> expected: swap.max = 0, swap.current = 0,
#             the writer is stopped (OOM kill or ENOSPC/ENOMEM) instead of swapping.
# Small limits keep the test far below the Docker VM's free memory.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

IMAGE="dsp/scanner:0.1.0"
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "$IMAGE not built (make up or docker compose build)"

WRITER='
import os
def rd(n):
    try:
        return open("/sys/fs/cgroup/" + n).read().strip()
    except OSError:
        return "n/a"
print("swap.max", rd("memory.swap.max"), flush=True)
chunk = os.urandom(1 << 20) * 16      # 16 MiB of synthetic random data
peak = 0
try:
    with open("/workspaces/fill.bin", "wb", buffering=0) as f:
        for i in range(1, 25):        # up to 384 MiB into a 512 MiB tmpfs, limit is 160 MiB
            f.write(chunk)
            sw = rd("memory.swap.current")
            peak = max(peak, int(sw) if sw.isdigit() else 0)
            print("written_mib", i * 16, "mem.current", rd("memory.current"), "swap.current", sw, flush=True)
except OSError as exc:
    print("write_stopped", type(exc).__name__, exc.errno, flush=True)
print("swap_peak", peak, flush=True)
'

run_case() {  # run_case <name> <extra docker args...>
    local name="$1"; shift
    local cname="dsp-swapcheck-$name-$$"
    docker run --name "$cname" --network none --cap-drop ALL --security-opt no-new-privileges:true \
        --read-only --user 10001:10001 --memory 160m "$@" \
        --tmpfs /workspaces:rw,noexec,nosuid,nodev,size=512m,mode=0700,uid=10001,gid=10001 \
        --entrypoint python "$IMAGE" -c "$WRITER" >"$TMP/$name.log" 2>&1 || true
    docker inspect --format '{{.State.OOMKilled}} {{.State.ExitCode}}' "$cname" >"$TMP/$name.state"
    docker rm "$cname" >/dev/null
}

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

info "control run (swap allowed)"
run_case control --memory-swap 1g
info "platform run (memswap_limit == mem_limit)"
run_case platform --memory-swap 160m

last() { grep "$2" "$TMP/$1.log" | tail -n1; }
ctrl_peak="$(last control swap_peak | awk '{print $2}')"
ctrl_peak="${ctrl_peak:-$(grep -o 'swap.current [0-9]*' "$TMP/control.log" | awk '{print $2}' | sort -n | tail -n1)}"
plat_max="$(last platform 'swap.max' | awk '{print $2}')"
plat_peak="$(grep -o 'swap.current [0-9]*' "$TMP/platform.log" | awk '{print $2}' | sort -n | tail -n1)"
plat_written="$(grep -o 'written_mib [0-9]*' "$TMP/platform.log" | awk '{print $2}' | tail -n1)"
read -r plat_oom plat_exit <"$TMP/platform.state"
read -r ctrl_oom ctrl_exit <"$TMP/control.state"

info "control:  swap peak ${ctrl_peak:-0} bytes, written $(grep -o 'written_mib [0-9]*' "$TMP/control.log" | awk '{print $2}' | tail -n1) MiB, OOMKilled=$ctrl_oom exit=$ctrl_exit"
info "platform: swap.max=${plat_max:-?}, swap peak ${plat_peak:-0} bytes, written ${plat_written:-0} MiB, OOMKilled=$plat_oom exit=$plat_exit, $(last platform write_stopped || true)"

failures=0
if [[ "${ctrl_peak:-0}" -gt 0 ]]; then ok "control swapped (${ctrl_peak} bytes): the probe detects swapping"; else
    fail "control did not swap: inconclusive (no swap on this host/VM?)"; failures=$((failures + 1)); fi
if [[ "$plat_max" == "0" ]]; then ok "platform: memory.swap.max = 0"; else fail "platform: memory.swap.max = $plat_max"; failures=$((failures + 1)); fi
if [[ "${plat_peak:-0}" == "0" ]]; then ok "platform: tmpfs pages never swapped (swap.current stayed 0)"; else
    fail "platform: swap.current reached $plat_peak"; failures=$((failures + 1)); fi
if [[ "$plat_oom" == "true" ]] || grep -q write_stopped "$TMP/platform.log"; then
    ok "platform: writer stopped at the limit (OOMKilled=$plat_oom) instead of swapping"
else
    fail "platform: writer was not stopped at the memory limit"; failures=$((failures + 1))
fi

(( failures == 0 )) || { fail "ST-DATA-03 failed"; exit 1; }
ok "ST-DATA-03 passed (H-03 confirmed on this runtime)"
