#!/usr/bin/env bash
# Preflight checks (IMPLEMENTATION-PLAN Phase 01, task 10). Read-only: changes nothing on the host
# or in the Docker VM. Exit code 1 on a blocking failure; warnings never block.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

GIB=$((1024 * 1024 * 1024))
failures=0
block() { fail "$*"; failures=$((failures + 1)); }

info "DevSecOps Platform preflight"
require_docker

# --- Docker Engine and Compose -------------------------------------------------------------
engine="$(docker version --format '{{.Server.Version}}')"
if version_ge "$engine" "26.0.0"; then
    ok "Docker Engine $engine (>= 26.0: internal networks do not forward external DNS, CVE-2024-29018)"
else
    block "Docker Engine $engine < 26.0: scanner DNS isolation is not guaranteed (ADR-016/021)"
fi
compose="$(docker compose version --short 2>/dev/null || echo 0)"
if version_ge "${compose#v}" "2.24.0"; then
    ok "Docker Compose $compose"
else
    block "Docker Compose $compose < 2.24 (needed for env_file 'required')"
fi
cgroup="$(docker info --format '{{.CgroupVersion}}')"
if [[ "$cgroup" == "2" ]]; then ok "cgroup v$cgroup"; else warn "cgroup v$cgroup: swap accounting checks (ST-DATA-03) assume cgroup v2"; fi

os="$(docker info --format '{{.OperatingSystem}}')"
kernel="$(docker info --format '{{.KernelVersion}}')"
info "${C_DIM}Runtime: $os, kernel $kernel${C_END}"
if [[ "$os" == *"Docker Desktop"* ]]; then
    warn "Docker Desktop: use it only within its licence terms (ADR-016), or use Docker Engine inside WSL2"
fi

# --- Kernel settings required by SonarQube (read through a throw-away container) ---------
probe="$(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
    --user 65534:65534 --entrypoint sh "$DSP_PROBE_IMAGE" -c \
    'printf "%s %s %s %s %s\n" "$(cat /proc/sys/vm/max_map_count)" "$(cat /proc/sys/fs/file-max)" \
        "$(awk "/^MemTotal/{print \$2}" /proc/meminfo)" "$(awk "/^MemAvailable/{print \$2}" /proc/meminfo)" \
        "$(awk "/^SwapTotal/{print \$2}" /proc/meminfo)"' 2>/dev/null)" \
    || die "could not run the kernel probe container ($DSP_PROBE_IMAGE)"
read -r max_map file_max mem_total_kb mem_avail_kb swap_kb <<<"$probe"

if (( max_map >= 524288 )); then
    ok "vm.max_map_count = $max_map (>= 524288)"
else
    block "vm.max_map_count = $max_map < 524288 (SonarQube/Elasticsearch). See docs/RUNBOOK.md; this script does not change it"
fi
if (( ${#file_max} > 18 )) || (( file_max >= 131072 )); then
    ok "fs.file-max = $file_max (>= 131072)"
else
    block "fs.file-max = $file_max < 131072. See docs/RUNBOOK.md"
fi

# --- Landlock: tool confinement (ADR-029) ---------------------------------------------------
# The scanner confines every tool with Landlock and refuses analyses of untrusted code below ABI 6
# (scanner/engine/sandbox/confine.py, MIN_ABI): filesystem rules, TCP connect/bind rules (ABI 4)
# and the signal / abstract UNIX socket scopes (ABI 6) are all required. Queried in a throw-away
# container of the scanner's own base image, under Docker's default seccomp profile.
landlock_min_abi=6
python_image="$(sed -n 's/^ARG PYTHON_IMAGE=//p' "$DSP_ROOT/scanner/Dockerfile" | head -n1)"
if abi="$(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
    --user 65534:65534 --entrypoint python3 "$python_image" -I -S -c \
    'import ctypes; c = ctypes.CDLL(None, use_errno=True); c.syscall.restype = ctypes.c_long; r = c.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint(1)); print(max(r, 0))' \
    2>/dev/null)" && [[ "$abi" =~ ^[0-9]+$ ]]; then
    if (( abi >= landlock_min_abi )); then
        ok "Landlock ABI $abi (>= $landlock_min_abi: tool confinement, ADR-029)"
    elif (( abi == 0 )); then
        block "Landlock is not available to containers (kernel, LSM list or seccomp). The scanner refuses every analysis (SANDBOX_UNAVAILABLE). See docs/COMPATIBILITY.md"
    else
        block "Landlock ABI $abi < $landlock_min_abi (Linux >= 6.12 needed): the scanner refuses every analysis (SANDBOX_UNAVAILABLE). See docs/COMPATIBILITY.md"
    fi
else
    block "could not run the Landlock probe container ($python_image)"
fi

# --- Memory against the owner targets (warnings only, P-02) --------------------------------
mem_total=$((mem_total_kb * 1024)); mem_avail=$((mem_avail_kb * 1024))
fmt() { awk -v b="$1" 'BEGIN{printf "%.2f GiB", b/1073741824}'; }
info "${C_DIM}Memory visible to Docker: total $(fmt "$mem_total"), available now $(fmt "$mem_avail"), swap $(fmt $((swap_kb * 1024)))${C_END}"
if (( mem_total >= 6 * GIB )); then
    ok "Docker memory $(fmt "$mem_total") covers the analysis target (<= 6 GiB)"
else
    warn "Docker memory $(fmt "$mem_total") is below the 6 GiB analysis target (fine for the <= 3 GiB at-rest target; see R-27)"
fi
running_dsp="$(dc ps -q 2>/dev/null | wc -l | tr -d ' ')"
if (( running_dsp == 0 && mem_avail < 3 * GIB )); then
    warn "Only $(fmt "$mem_avail") available now: other workloads use the Docker VM; the stack needs ~3 GiB at rest"
fi
if (( swap_kb > 0 )); then
    warn "The Docker host/VM has swap. Containers are denied swap (memswap_limit == mem_limit), but other processes are not (RR-7)"
fi

# --- Disk -----------------------------------------------------------------------------------
free_kb="$(df -Pk "$DSP_ROOT" | awk 'NR==2{print $4}')"
if (( free_kb >= 10 * 1024 * 1024 )); then
    ok "Free disk at the project location: $(fmt $((free_kb * 1024)))"
else
    warn "Free disk $(fmt $((free_kb * 1024))) < 10 GiB (images, SonarQube volumes)"
fi

# --- Published port -------------------------------------------------------------------------
owner="$(docker ps --filter "publish=$DSP_PUBLIC_PORT" --format '{{.Names}} ({{.Label "com.docker.compose.project"}})' | head -n1)"
if [[ -n "$owner" && "$owner" != *"(${DSP_PROJECT})" ]]; then
    block "127.0.0.1:$DSP_PUBLIC_PORT is already published by container $owner. Stop it, or set DSP_PUBLIC_PORT (OAuth redirect URIs assume 3000)"
elif [[ -z "$owner" ]] && (exec 3<>"/dev/tcp/127.0.0.1/$DSP_PUBLIC_PORT") 2>/dev/null; then
    block "127.0.0.1:$DSP_PUBLIC_PORT is already in use by a host process"
else
    ok "127.0.0.1:$DSP_PUBLIC_PORT available for the platform"
fi
[[ "$DSP_PUBLIC_PORT" == "3000" ]] || warn "DSP_PUBLIC_PORT=$DSP_PUBLIC_PORT: the documented entry point and OAuth redirect URIs use 3000"

# --- WSL2 notes -----------------------------------------------------------------------------
if [[ "$kernel" == *"WSL2"* || "$kernel" == *"microsoft"* ]]; then
    info "${C_DIM}WSL2 detected: VM memory and swap are set in %UserProfile%\\.wslconfig ([wsl2] memory=, swap=). Not changed by this script.${C_END}"
fi

if (( failures > 0 )); then
    fail "$failures blocking check(s) failed"
    exit 1
fi
ok "preflight passed"
