#!/usr/bin/env bash
# Heavy test groups on a disposable GitHub-hosted runner (ADR-034). CI validates this project only;
# it is never the platform's analysis engine. Every run starts from a fresh VM, builds the images
# from the checked-out commit, generates its own synthetic secrets (bootstrap) and uses no
# repository secret.
#
#   ci-heavy.sh probe          kernel, LSMs, Landlock ABI, memory, swap, cgroup, disk (step summary)
#   ci-heavy.sh run <group>    sec | int | tools | sources | gate
#   ci-heavy.sh collect <dir>  diagnostics for the artifact: container state and logs, OOM kills
#
# Not for a shared host: `run` builds and starts the stack and leaves it up for `collect`.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root" || exit 2
export DSP_PUBLIC_PORT="${DSP_PUBLIC_PORT:-3100}"
PY="${PYTHON:-python3}"

probe() {
    # Same pinned image and query as preflight.sh (landlock_create_ruleset with the VERSION flag).
    local abi image
    image="$(sed -n 's/^ARG PYTHON_IMAGE=//p' scanner/Dockerfile | head -n1)"
    abi="$(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
        --user 65534:65534 --entrypoint python3 "$image" -I -S -c \
        'import ctypes; c = ctypes.CDLL(None, use_errno=True); c.syscall.restype = ctypes.c_long; r = c.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint(1)); print(max(r, 0))' \
        2>/dev/null || echo "probe failed")"
    printf '| Fact | Value |\n|---|---|\n'
    printf '| Kernel | `%s` |\n' "$(uname -r)"
    printf '| LSMs | `%s` |\n' "$(cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)"
    printf '| Landlock ABI (unprivileged container) | `%s` |\n' "$abi"
    printf '| CPUs | %s |\n' "$(nproc)"
    printf '| Memory | %s |\n' "$(free -h | awk '/^Mem:/{print $2 " total, " $7 " available"}')"
    printf '| Swap | %s |\n' "$(free -h | awk '/^Swap:/{print $2}')"
    printf '| cgroup | `%s` |\n' "$(stat -fc %T /sys/fs/cgroup)"
    printf '| vm.max_map_count | %s |\n' "$(cat /proc/sys/vm/max_map_count)"
    printf '| Free disk | %s |\n' "$(df -h --output=avail "$root" | tail -1 | tr -d ' ')"
    printf '| Docker | %s |\n' "$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
}

failures=0
step() {  # step <name> <cmd...>: runs every step of a group, counts the failures
    local name="$1"; shift
    echo "::group::$name"
    "$@"
    local rc=$?
    echo "::endgroup::"
    if (( rc == 0 )); then echo "PASS $name"; else echo "FAIL $name (rc=$rc)"; failures=$((failures + 1)); fi
    return 0
}

up_test_stack() {
    DSP_COMPOSE_TEST=1 bash deploy/scripts/up.sh
}

run() {
    local group="$1"
    case "$group" in
        sec)
            step "up (test overlay)" up_test_stack
            step "harden-check" bash deploy/scripts/harden-check.sh
            step "net-check" bash deploy/scripts/net-check.sh
            step "swap-check" bash deploy/scripts/swap-check.sh
            step "measure (at rest)" bash deploy/scripts/measure.sh
            ;;
        int)
            step "up (test overlay)" up_test_stack
            step "test-int" "$PY" deploy/tests/engine_check.py --port "$DSP_PUBLIC_PORT"
            step "test-report" "$PY" deploy/tests/report_check.py --port "$DSP_PUBLIC_PORT"
            ;;
        tools)
            step "up (test overlay)" up_test_stack
            step "test-tools" "$PY" deploy/tests/tools_check.py --port "$DSP_PUBLIC_PORT"
            ;;
        sources)
            step "up (test overlay)" up_test_stack
            step "test-sources" "$PY" deploy/tests/sources_check.py --port "$DSP_PUBLIC_PORT"
            ;;
        gate)
            # Fresh installation in its own project (dspgate, port 3101); needs the images only.
            # shellcheck disable=SC2016  # expanded by the inner shell
            step "build images" bash -c 'source deploy/scripts/lib.sh && dc build'
            step "test-gate" bash deploy/tests/gate_check.sh
            ;;
        *)
            echo "unknown group: $group (sec | int | tools | sources | gate)" >&2
            return 2
            ;;
    esac
    (( failures == 0 ))
}

collect() {
    local out="$1" c
    mkdir -p "$out"
    probe > "$out/runner.md" 2>&1
    docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}' > "$out/containers.txt" 2>&1
    docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' > "$out/stats.txt" 2>&1
    # Platform logs go through the redaction logger (no tokens, no source code, no finding text);
    # the secrets of this run are synthetic and die with the VM.
    for c in $(docker ps -a --format '{{.Names}}' | grep -E '^(dsp|dspgate)-' || true); do
        docker logs --tail 2000 "$c" > "$out/log-$c.txt" 2>&1
    done
    sudo dmesg 2>/dev/null | grep -iE 'oom|killed process|landlock' > "$out/dmesg-oom.txt" || true
    return 0
}

case "${1:-}" in
    probe) probe ;;
    run) run "${2:?group}" ;;
    collect) collect "${2:?output directory}" ;;
    *) echo "usage: $0 probe | run <group> | collect <dir>" >&2; exit 2 ;;
esac
