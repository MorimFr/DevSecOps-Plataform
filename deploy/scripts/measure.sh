#!/usr/bin/env bash
# Resource snapshot of the dsp stack (PT-01 when taken >= 10 minutes after healthy).
# Memory = cgroup usage reported by `docker stats` (includes tmpfs pages and page cache charged
# to the container). Disk = images, volumes and container writable layers of this project only.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_docker

samples="${1:-1}"
GIB=1073741824

to_bytes() {  # "123.4MiB" -> bytes
    awk -v v="$1" 'BEGIN{
        n=v; sub(/[A-Za-z]+$/,"",n); u=v; sub(/^[0-9.]+/,"",u)
        m=1; if(u=="KiB"||u=="kB")m=1024; else if(u=="MiB"||u=="MB")m=1048576; else if(u=="GiB"||u=="GB")m=1073741824
        printf "%.0f", n*m}'
}

mapfile -t ids < <(docker ps -q --filter "label=com.docker.compose.project=$DSP_PROJECT")
(( ${#ids[@]} > 0 )) || die "no running dsp containers"

for ((i = 1; i <= samples; i++)); do
    total=0
    printf '%-10s %12s %10s %8s\n' SERVICE MEM_USED MEM_LIMIT CPU%
    while IFS='|' read -r name usage cpu pids; do
        used="${usage%% / *}"; limit="${usage##* / }"
        bytes="$(to_bytes "$used")"; total=$((total + bytes))
        svc="${name#dsp-}"; svc="${svc%-1}"
        printf '%-10s %12s %10s %8s  pids=%s\n' "$svc" "$used" "$limit" "$cpu" "$pids"
    done < <(docker stats --no-stream --format '{{.Name}}|{{.MemUsage}}|{{.CPUPerc}}|{{.PIDs}}' "${ids[@]}" | sort)
    awk -v t="$total" -v g=$GIB 'BEGIN{printf "TOTAL      %9.2f GiB   (target at rest <= 3 GiB)\n", t/g}'
    (( i < samples )) && sleep 5
done

echo
echo "Disk (this project only):"
docker image ls --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -E '^(dsp/|sonarqube:26\.12|postgres:17\.12)' || true
docker system df -v 2>/dev/null | awk '/VOLUME NAME/{f=1;print;next} f&&/^dsp_/{print} f&&/^$/{f=0}'
docker ps -s --filter "label=com.docker.compose.project=$DSP_PROJECT" --format '{{.Names}} writable-layer={{.Size}}'
