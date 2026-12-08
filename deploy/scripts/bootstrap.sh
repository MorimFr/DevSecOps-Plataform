#!/usr/bin/env bash
# Generate local secrets with the OS CSPRNG (first run only; existing files are never
# overwritten). IMPLEMENTATION-PLAN Phase 01, task 9. SECURITY section 4.
#
# Files (deploy/secrets/, git-ignored):
#   postgres_password         PostgreSQL password for the `sonar` role (postgres, sonarqube)
#   sonarqube_admin_password  SonarQube admin password (backend only)
#   worker_secret             backend -> scanner worker bearer secret (backend only)
#   worker_secret_sha256      SHA-256 verifier of worker_secret (scanner only). Derived: rewritten
#                             whenever it does not match worker_secret (correction 1.2)
#   github_client_secret      GitHub App client secret (backend only). Optional: created empty;
#   entra_client_secret       Entra application client secret (backend only). The operator
#                             fills them after registering the applications (RUNBOOK section 9)
#
# The Phase 01 file `scanner.env` (a copy of the secret in the scanner's environment) is obsolete:
# it is deleted when it holds exactly the current worker secret.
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

sha256_hex() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | cut -d' ' -f1
    else
        shasum -a 256 | cut -d' ' -f1
    fi
}

verifier="$(printf '%s' "$(cat "$DSP_SECRETS/worker_secret")" | sha256_hex)"
[[ "$verifier" =~ ^[0-9a-f]{64}$ ]] || die "could not compute the worker secret verifier"
if [[ -s "$DSP_SECRETS/worker_secret_sha256" \
    && "$(cat "$DSP_SECRETS/worker_secret_sha256")" == "$verifier" ]]; then
    dim "kept      deploy/secrets/worker_secret_sha256"
else
    rm -f -- "$DSP_SECRETS/worker_secret_sha256"
    printf '%s' "$verifier" >"$DSP_SECRETS/worker_secret_sha256"
    chmod 0444 "$DSP_SECRETS/worker_secret_sha256"
    info "generated deploy/secrets/worker_secret_sha256"
fi

# Optional provider client secrets: never generated (they come from the provider's
# registration), never overwritten. Empty = OAuth not configured for that provider.
optional_secret() {
    local name="$1" path="$DSP_SECRETS/$1"
    if [[ -e "$path" ]]; then
        dim "kept      deploy/secrets/$name"
        return
    fi
    : >"$path"
    chmod 0644 "$path"
    info "created   deploy/secrets/$name (empty: OAuth not configured)"
}
optional_secret github_client_secret
optional_secret entra_client_secret

if [[ -f "$DSP_SECRETS/scanner.env" ]]; then
    if grep -qx "DSP_WORKER_SECRET=$(cat "$DSP_SECRETS/worker_secret")" "$DSP_SECRETS/scanner.env"; then
        rm -f -- "$DSP_SECRETS/scanner.env"
        info "removed   deploy/secrets/scanner.env (obsolete copy of the worker secret)"
    else
        warn "deploy/secrets/scanner.env is obsolete and unused: review it and delete it manually"
    fi
fi

if git -C "$DSP_ROOT" check-ignore -q "deploy/secrets/postgres_password" 2>/dev/null; then
    ok "secrets present and git-ignored"
else
    die "deploy/secrets/ is not git-ignored: fix .gitignore before continuing"
fi
