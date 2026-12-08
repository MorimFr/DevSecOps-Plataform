#!/usr/bin/env bash
# Shared helpers for the deploy scripts. Sourced, never executed directly.
# Every Docker command is scoped to the Compose project "dsp": no other project, container or
# volume on the host is touched.

set -euo pipefail

# Native path form: on Git Bash `pwd -W` gives C:/..., which both bash and Windows programs
# (docker.exe, git.exe) accept; elsewhere plain `pwd`.
DSP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && { pwd -W 2>/dev/null || pwd; })"
DSP_DEPLOY="$DSP_ROOT/deploy"
DSP_SECRETS="$DSP_DEPLOY/secrets"
DSP_PROJECT="${DSP_PROJECT:-dsp}"
DSP_PUBLIC_PORT="${DSP_PUBLIC_PORT:-3000}"
export DSP_PUBLIC_PORT

# Pinned helper image used to read kernel settings of the Docker VM/host (already part of the
# stack, see VERSIONS.md). Runs with no network and no capabilities.
# shellcheck disable=SC2034  # used by the scripts that source this file
DSP_PROBE_IMAGE="postgres:17.12-alpine3.24@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"

# Git Bash on Windows rewrites arguments that look like POSIX paths; Docker needs them verbatim.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"
# With path conversion off, native Windows programs (Git Bash's curl.exe) get "/dev/null"
# verbatim and fail to open it (curl exit 23). Use this as the discard path for their output.
# shellcheck disable=SC2034  # used by the scripts that source this file
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) DSP_NULL="NUL" ;; *) DSP_NULL="/dev/null" ;; esac

if [[ -t 1 ]]; then
    C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_END=$'\e[0m'
else
    C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_END=""
fi

info() { printf '%s\n' "$*"; }
ok()   { printf '%s[PASS]%s %s\n' "$C_OK" "$C_END" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$C_WARN" "$C_END" "$*"; }
fail() { printf '%s[FAIL]%s %s\n' "$C_ERR" "$C_END" "$*"; }
die()  { printf '%s[ERROR]%s %s\n' "$C_ERR" "$C_END" "$*" >&2; exit 1; }
dim()  { printf '%s%s%s\n' "$C_DIM" "$*" "$C_END"; }

# DSP_COMPOSE_TEST=1 adds the test overlay (synthetic analyses, short retention): integration and
# security tests only. deploy/compose.local-sources.yaml (git-ignored, written by the operator from
# compose.local-sources.example.yaml) adds the read-only local-source mounts when it exists.
dc() {
    local files=(-f "$DSP_DEPLOY/compose.yaml")
    if [[ -f "$DSP_DEPLOY/compose.local-sources.yaml" ]]; then
        files+=(-f "$DSP_DEPLOY/compose.local-sources.yaml")
    fi
    if [[ "${DSP_COMPOSE_TEST:-0}" == "1" ]]; then
        files+=(-f "$DSP_DEPLOY/compose.test.yaml")
    fi
    docker compose --project-directory "$DSP_DEPLOY" "${files[@]}" -p "$DSP_PROJECT" "$@"
}

# Container ID of a service of this project (empty if not running).
cid() {
    dc ps -q "$1" 2>/dev/null || true
}

require_docker() {
    command -v docker >/dev/null 2>&1 || die "docker CLI not found"
    docker info >/dev/null 2>&1 || die "Docker daemon not reachable"
    docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin not found"
}

secrets_present() {
    # The provider client secrets are optional: present (possibly empty) is enough.
    [[ -s "$DSP_SECRETS/postgres_password" && -s "$DSP_SECRETS/sonarqube_admin_password" \
        && -s "$DSP_SECRETS/worker_secret" && -s "$DSP_SECRETS/worker_secret_sha256" \
        && -f "$DSP_SECRETS/github_client_secret" && -f "$DSP_SECRETS/entra_client_secret" ]]
}

# Version comparison: returns 0 if $1 >= $2 (dotted numeric).
version_ge() {
    [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}
