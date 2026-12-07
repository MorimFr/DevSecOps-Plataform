#!/usr/bin/env bash
# Generate local secrets with the OS CSPRNG (first run only; existing files are never
# overwritten). IMPLEMENTATION-PLAN Phase 01, task 9. SECURITY section 4.
#
# Files (deploy/secrets/, git-ignored):
#   postgres_password         PostgreSQL password for the `sonar` role (postgres, sonarqube)
#   sonarqube_admin_password  SonarQube admin password (backend only)
#   worker_secret             backend -> scanner worker shared secret (backend file)
#   scanner.env               the same worker secret, as the scanner's only copy (env_file)
#
# Permissions: directory 0700 (the access control on the host); files 0444, because Compose
# bind-mounts file secrets with their host ownership and the containers run as other UIDs.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

umask 077
mkdir -p "$DSP_SECRETS"
chmod 0700 "$DSP_SECRETS"

rand_hex() {
    # 32 bytes from the kernel CSPRNG, hex-encoded (64 characters).
    head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n'
}

write_secret() {
    local name="$1" value="$2" path="$DSP_SECRETS/$1"
    if [[ -s "$path" ]]; then
        dim "kept      deploy/secrets/$name"
        return
    fi
    printf '%s' "$value" >"$path"
    chmod 0444 "$path"
    info "generated deploy/secrets/$name"
}

write_secret postgres_password "$(rand_hex)"
# SonarQube enforces complexity (upper, lower, digit, special): fixed class markers around
# 256 random bits.
write_secret sonarqube_admin_password "Dsp!$(rand_hex)Z9"
write_secret worker_secret "$(rand_hex)"

if [[ -s "$DSP_SECRETS/scanner.env" ]]; then
    dim "kept      deploy/secrets/scanner.env"
else
    printf 'DSP_WORKER_SECRET=%s\n' "$(cat "$DSP_SECRETS/worker_secret")" >"$DSP_SECRETS/scanner.env"
    chmod 0444 "$DSP_SECRETS/scanner.env"
    info "generated deploy/secrets/scanner.env"
fi

if ! grep -qx "DSP_WORKER_SECRET=$(cat "$DSP_SECRETS/worker_secret")" "$DSP_SECRETS/scanner.env"; then
    die "deploy/secrets/scanner.env does not match deploy/secrets/worker_secret"
fi

if git -C "$DSP_ROOT" check-ignore -q "deploy/secrets/postgres_password" 2>/dev/null; then
    ok "secrets present and git-ignored"
else
    die "deploy/secrets/ is not git-ignored: fix .gitignore before continuing"
fi
