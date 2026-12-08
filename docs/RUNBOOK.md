# Runbook (draft, Phase 04)

> Installation and operation of the platform. Scope: Phases 01–04 (Docker foundation, scan engine, the five real
> tools, and the sources of §9; the web UI for sources arrives in Phase 06). Linux, Windows + Docker Desktop and
> Windows + Docker Engine inside WSL2. Remote deployment (VPS/Azure, SSH tunnel) is completed in Phase 07.

## 1. Deployment prerequisites (owner conditions, binding)

These come from the owner's residual-risk decisions (THREAT-MODEL §6). A deployment that does not meet them is outside
the accepted risk.

| Condition | Risk | How |
|---|---|---|
| Full-disk encryption on every host that processes sensitive code | RR-3 | BitLocker (Windows), LUKS (Linux), Azure Disk Encryption |
| One operator per installation. Remote deployments: individual SSH keys, no shared accounts | RR-5 | SSH key-only login per person (ADR-015) |
| Host swap, hibernation and crash-dump protections applied **before** use with sensitive data | RR-7 | §6 below |

## 2. Host requirements

| Item | Requirement | Checked by |
|---|---|---|
| Docker Engine | ≥ 26.0 (internal networks do not forward external DNS, CVE-2024-29018) | `make preflight` |
| Docker Compose | v2 ≥ 2.24 | `make preflight` |
| `vm.max_map_count` | ≥ 524288 | `make preflight` (read-only) |
| `fs.file-max` | ≥ 131072 | `make preflight` |
| Landlock | ABI ≥ 6 available to containers (Linux ≥ 6.12, Landlock in the LSM list, default seccomp profile). Below it the scanner refuses every analysis (ADR-029) | `make preflight` (blocking) |
| Memory | Targets: ≤ 3 GiB at rest, ≤ 6 GiB during analyses (to be validated; ARCHITECTURE §12) | `make preflight` (warning only) |
| Free disk | ~10 GiB (images ~1.5 GiB, SonarQube/PostgreSQL volumes) | `make preflight` (warning) |
| Port | `127.0.0.1:3000` free | `make preflight` |
| Host tools | `bash`, `make` (optional), `git`, coreutils. No Python/Node needed on the host. | — |

Docker Desktop may only be used within its licence terms (ADR-016). Docker Engine inside a WSL2 distribution is the
licence-free alternative on Windows.

## 3. First start

```bash
make preflight     # read-only checks; changes nothing
make up            # = bash deploy/scripts/up.sh
```

`make up` runs, in order:
1. preflight;
2. secret generation (first run only, `deploy/secrets/`, git-ignored; the scanner's worker-secret verifier is
   derived on every run);
3. image build;
4. all five services until healthy;
5. a wait until the backend reports the SonarQube gate open.

The backend runs the SonarQube bootstrap itself: it replaces the default `admin` password, sets
`sonar.forceAuthentication=false`, makes project visibility private by default, and verifies that anonymous users are
read-only. It runs again at every SonarQube start and re-verifies every 5 minutes. Until the running instance is
verified, `http://sonar.localhost:3000/sonarqube/` answers **503** ("not available yet"). It also answers 503 while a
discarded analysis' SonarQube project still awaits confirmed deletion. This holds for a bare
`docker compose up`, restarts and an interrupted bootstrap too (fail-closed gate, Phase 02), so the default
password is never reachable through the published port.

Open `http://127.0.0.1:3000`. SonarQube has its own origin on the same port (ADR-028):
`http://sonar.localhost:3000/sonarqube/` (anonymous, read-only). Browsers resolve `*.localhost` to the loopback
themselves (no hosts-file entry; validated in Edge and Firefox, H-29). Old links to
`http://127.0.0.1:3000/sonarqube/` redirect there. Remotely, the same single SSH forward works
(`ssh -L 3000:127.0.0.1:3000 …`, then open `http://sonar.localhost:3000/sonarqube/` locally).

Without `make` (e.g. Git Bash on Windows): `bash deploy/scripts/up.sh`, and likewise for the other scripts.

The first start initialises the SonarQube database and indices and takes several minutes. Later starts are faster.

## 4. Daily operation

| Task | Command |
|---|---|
| Status | `make ps` |
| Logs | `make logs` or `make logs SERVICE=sonarqube` |
| Stop (data kept) | `make down` |
| Start again | `make up` (idempotent; add nothing) |
| Hardening check | `make harden-check` (ST-HARD-01/02) |
| Network isolation check | `make net-check` (ST-NET-01/06-08/11/12, ST-SQ-05/07, ST-SEC-05, communication matrix, H-01) |
| Swap protection check | `make swap-check` (ST-DATA-03 / H-03; two short-lived 160 MiB containers, no network) |
| All runtime security checks | `make test-sec` |
| Resource snapshot | `make measure` |
| Static checks and unit tests | `make check` |
| Start with the test overlay (synthetic analyses, 20 s retention) | `make up-test` — test/validation only |
| Engine integration checks | `make test-int` (needs `make up-test`; restarts the dsp scanner and backend containers once each) |
| Real-tool checks (Phase 03) | `make test-tools` (needs `make up-test`; synthetic repositories only; runs a vulnerability DB update) |
| Source checks (Phase 04) | `make test-sources` (needs `make up-test`; synthetic ZIP and local fixture, one public sample repository cloned read-only without credentials; `NETWORK=0` skips the clones) |
| Performance and worst case (PT-02b, PT-03) | `make test-perf` (needs `make up-test`; generated repositories, up to a ~1 GiB snapshot; ~30–60 min) |
| Vulnerability DB status | `GET /api/maintenance/vulnerability-db` (version, age, `stale` after 7 days, last update) |
| Update vulnerability DB | `POST /api/maintenance/vulnerability-db` with `Origin` and `X-DSP-Request: 1` (UI button in Phase 06). Refused while an analysis runs; no analysis starts until it ends (≤ 15 min window to the Trivy registries only) |
| Startup gate checks | `make test-gate` (separate disposable project `dspgate` on port 3101; removed at the end) |
| Browser origin checks | `make test-browser` (H-27/H-29 in the installed Edge/Chrome and Firefox, headless, throw-away profiles) |

Port: `DSP_PUBLIC_PORT` (default 3000) sets the published loopback port. The nginx Host allowlist (platform and
`sonar.localhost`), the SonarQube origin and redirect, the backend's allowed origins and the OAuth redirect URIs (`http://127.0.0.1:<port>/api/providers/<p>/callback`)
all follow it. Register the matching redirect URIs at the providers (§9.5, §9.6).

## 5. Reset (destructive)

`make reset` removes **only** the Compose project `dsp`: its containers, networks and the volumes `dsp_postgres_data`,
`dsp_sonarqube_data`, `dsp_sonarqube_extensions`. It asks you to type `reset` (non-interactive:
`DSP_CONFIRM_RESET=yes`). Secrets are kept unless `DSP_RESET_SECRETS=yes`. Nothing else on the host is touched.

*(Phase 03)* The scanner's `dsp_tool_cache` volume holds only the public Trivy DB. A reset deletes it as well; until
the DB is updated again, every analysis that selects Trivy reports it `FAILED` with the update instruction.

Deleting a volume frees disk blocks but does not overwrite them (RR-3). Full-disk encryption is the control for
physical remanence.

## 6. Platform notes

### 6.1 Linux (reference platform)

```bash
sudo sysctl -w vm.max_map_count=524288 fs.file-max=131072          # if preflight reports lower values
printf 'vm.max_map_count=524288\nfs.file-max=131072\n' | sudo tee /etc/sysctl.d/99-sonarqube.conf
```

RR-7: disable swap or use encrypted swap (`cryptswap`), disable hibernation, and disable or restrict kernel crash dumps
(`kdump`, `systemd-coredump` with `Storage=none`).

### 6.2 Windows 11 + Docker Desktop (WSL2 backend)

- Observed on the development workstation: Docker Desktop's VM reports `vm.max_map_count = 1048576`, which already
  meets the requirement (H-07, see the Phase 01 report).
- VM memory and swap are set in `%UserProfile%\.wslconfig`. Example (applied with `wsl --shutdown`, which stops
  every WSL distribution and Docker Desktop):

  ```ini
  [wsl2]
  memory=7GB
  swap=0
  ```

  `memory` must cover the analysis target (≤ 6 GiB for the stack, plus the VM). `swap=0` is the RR-7 protection for
  the VM. The platform never changes this file.
- RR-7 on the Windows host: `powercfg /hibernate off` (admin) and restrict crash dumps (System → Advanced → Startup and
  Recovery → Write debugging information: *None* or *Small memory dump*).
- The Windows host itself must have enough free RAM. If Windows pages the WSL2 VM, SonarQube stalls (observed in
  Phase 01; see the report).

### 6.3 Windows 11 + Docker Engine inside WSL2

Same as Linux inside the distribution (sysctl in `/etc/sysctl.d/`, `[boot] command=` in `/etc/wsl.conf` if the
setting does not persist), plus the `.wslconfig` memory/swap notes above. No Docker Desktop licence is needed.

## 7. Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| Preflight: port 3000 already published | Another container or process uses it | Stop it, or set `DSP_PUBLIC_PORT` (every origin-dependent setting follows it, see §4) |
| `http://sonar.localhost:<port>/sonarqube/` answers 503 | SonarQube starting, restarting, the backend has not verified the bootstrap yet, or a discarded project awaits confirmed deletion | Wait; `/api/status` shows `sonarqube.state` and `cleanup.pending`; `make logs SERVICE=backend` shows the verification or cleanup failure |
| `sonar.localhost` does not resolve in the browser | Browser or proxy policy that does not map `*.localhost` to the loopback (H-29) | Use a supported browser without a proxy for `*.localhost`; if none is possible, ADR-028 option B (port 3001) is the approved fallback |
| Discard answers 202 `PENDING`/`FAILED` | SonarQube unavailable, or the scanner could not confirm the workspace wipe | Nothing to do: cleanups are retried in the background (the analysis answers 410 meanwhile); `FAILED` after 8 attempts is logged as an error and still retried |
| New analysis refused with `WORKSPACE_RESIDUAL` (503) | A previous workspace could not be confirmed deleted | The scanner retries every maintenance pass; if it persists, `make logs SERVICE=scanner` and restart the scanner (its tmpfs is discarded) |
| Scanner log: `Landlock ABI … < 6`, analyses refused with `SANDBOX_UNAVAILABLE` / tools exit 125 | Kernel without Landlock ABI ≥ 6 (ADR-029, H-30) | Use a kernel ≥ 6.12 with Landlock enabled (Docker Desktop's WSL2 kernel qualifies); isolation is never reduced and tools never run unconfined |
| Analysis `FAILED` with `SNAPSHOT_INTEGRITY_LOST` | A tool changed the read-only snapshot in a way the worker could not restore (ADR-029 amendment) | Treat the repository or the tool as suspect; the later tools did not run and the workspace was wiped. Report it |
| Backend log: `sonarqube verification failed` repeatedly | The SonarQube admin password differs from `deploy/secrets/sonarqube_admin_password` (changed outside the platform) | Restore the password, or `make reset` (destroys SonarQube data) |
| Frontend exits: `expected exactly one default route (the public network)` | The `public` network is missing or another non-internal network was attached to the frontend | Restore `deploy/compose.yaml` networks (ADR-025/027) |
| Preflight: `vm.max_map_count` too low | Host/VM kernel setting | §6 (the platform never changes host settings) |
| SonarQube `unhealthy` on first start | Slow first initialisation (CPU/memory contention) | `make logs SERVICE=sonarqube`; wait for `SonarQube is operational`, then `make up` again |
| SonarQube bootstrap: "admin login fails with both…" | The admin password was changed outside the platform | `make reset` (destroys SonarQube data) |
| `secret "worker_secret_sha256"` file not found | Secrets not generated or generated by Phase 01 | `make bootstrap` (derives the verifier and deletes the obsolete `scanner.env`) |
| SonarQube restarts once after `SonarQube is operational`; log shows `Fail to unzip plugin … No space left on device` | Temp directory too small (fixed in Phase 01: `SONAR_PATH_TEMP` is inside `sonarqube_data`) | Check `deploy/compose.yaml` was not changed back to a tmpfs temp |
| `make up`: `application not healthy after 7m0s` on the first start | Cold initialisation slower than the wait on a loaded host (observed: 12 min with ~0.2 GB free host RAM) | Wait for `SonarQube is operational` in the logs, then `make up` again (idempotent) |

## 8. Secrets

See [deploy/secrets/README.md](../deploy/secrets/README.md). Generated once with the OS CSPRNG. Never commit, copy
or share them. Rotation needs `make reset` for the values stored inside SonarQube/PostgreSQL.

On Windows (NTFS) the POSIX modes set by `bootstrap.sh` (directory 0700, files 0444) are only emulated. The effective
protection is the NTFS ACL inherited from the folder the repository lives in. Keep the repository inside your user
profile, and check with `icacls deploy\secrets\*` that only your account, `SYSTEM` and `Administrators` have access.
The platform does not change ACLs.

## 9. Sources (Phase 04)

Every source ends up as a read-only snapshot in the scanner's tmpfs workspace. Provider and Git URL sources are cloned
by git through the backend's egress gateway during a single acquisition window (one host, at most 10 minutes),
closed before any tool runs. Nothing is fetched during the scan.

Settings are environment variables read by `make up`: export them in the shell, or put them in `deploy/.env`
(git-ignored). Client secrets are files in `deploy/secrets/` (git-ignored; `make bootstrap` creates them empty).

| Variable / file | Purpose | Default |
|---|---|---|
| `DSP_EGRESS_GIT_HOSTS` | Git hosts that may be cloned (comma-separated DNS names; no IPs, ports or wildcards) | `github.com,dev.azure.com` |
| `DSP_GITHUB_CLIENT_ID` + `deploy/secrets/github_client_secret` | GitHub App (§9.5) | unset: GitHub sign-in disabled |
| `DSP_ENTRA_CLIENT_ID` + `deploy/secrets/entra_client_secret` | Microsoft Entra app for Azure DevOps (§9.6) | unset: Azure DevOps sign-in disabled |
| `DSP_ENTRA_TENANT` | `organizations` (any work or school tenant) or one tenant ID | `organizations` |

After a change, run `make up` again (the backend is recreated; every browser session and provider token is dropped).

### 9.1 Browser session

The UI creates a session cookie (`dsp_session`, `HttpOnly`) on first use. Every change (analysis, upload, discard,
provider connection) needs it. Sessions live in the backend's memory only: after 8 hours idle, 24 hours in total,
or a backend restart, the session is gone and provider connections must be made again. Sign in to providers from
`http://127.0.0.1:<port>` exactly, not `localhost`: the redirect URIs are registered for `127.0.0.1`.

### 9.2 Git URL

- HTTPS only, host on `DSP_EGRESS_GIT_HOSTS`, no credentials in the URL, no query or fragment.
- Optional branch or tag (validated) and optional history scan (`--depth 500`, Q-02; truncation is reported).
- A private repository needs a credential in the analysis request (`credential`, held in memory for the clone only).
- Failures are reported as codes (`GIT_AUTH_FAILED`, `GIT_REPO_NOT_FOUND`, `GIT_REF_NOT_FOUND`, `GIT_NETWORK_FAILED`,
  `WORKSPACE_CAPACITY_EXCEEDED`); git's own messages are never shown.

### 9.3 ZIP upload

Up to 200 MiB per archive, 1 GiB extracted, 100,000 entries, ratio 100:1 (whole archive, and per entry above 1 MiB),
depth 64. Links, devices, encrypted entries, unsafe names and nested archives are refused or not opened. At most 8
uploads may wait in one session; an upload expires after 15 minutes and is usable once, by its own session.

### 9.4 Local directories

Nothing on the host is visible to the platform by default. To allow a directory:

1. `cp deploy/compose.local-sources.example.yaml deploy/compose.local-sources.yaml` (git-ignored).
2. Keep one bind per directory: `source` = absolute host path, `target` = `/mnt/sources/<alias>` (alias
   `[a-z0-9][a-z0-9_-]{0,31}`), always `read_only: true` and `create_host_path: false`.
3. `make up`. The deploy scripts add the file automatically; the UI lists the aliases.

Never mount a home directory, `~/.ssh`, `~/.aws`, `~/.azure`, `~/.config`, `~/.kube`, `~/.docker`, a credential store,
the Docker socket or `/`. A writable mount is refused (`LOCAL_SOURCE_NOT_READ_ONLY`). The user picks an alias and a
relative path; links and special files inside the tree are skipped (never followed) and counted in the analysis timeline. On Windows + Docker Desktop, use
a path Docker Desktop shares (for example under your user profile); the read-only flag is enforced by Docker.

### 9.5 GitHub App (manual; needs the owner's GitHub account)

The platform never creates or changes registrations. To enable GitHub sign-in:

1. GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App** (for an organization: the organization's
   settings).
2. **Callback URL:** `http://127.0.0.1:<port>/api/providers/github/callback` (`<port>` = `DSP_PUBLIC_PORT`, default
   3000). Keep **Expire user authorization tokens** enabled. Leave **Request user authorization during installation**
   and **Device flow** off. **Webhook:** clear **Active**.
3. **Permissions → Repository:** `Contents: Read-only` and `Metadata: Read-only`. No other repository, organization or
   account permission. Never write, administration or workflow permissions.
4. Create the app. Copy the **Client ID** (not the App ID) into `DSP_GITHUB_CLIENT_ID`. **Generate a new client
   secret** and save it, alone on one line, in `deploy/secrets/github_client_secret`.
5. **Install App** on the account or organization, choosing only the repositories to analyse.
6. `make up`. Sign in from the UI. The token is the intersection of the app's and the user's permissions.

### 9.6 Microsoft Entra ID app for Azure DevOps (manual; needs a tenant administrator's approval)

Azure DevOps uses Microsoft Entra ID (MSAL, authorization code + PKCE); the legacy Azure DevOps OAuth is not used.

1. Microsoft Entra admin center → App registrations → **New registration**. Supported account types: **Accounts in
   any organizational directory** (with `DSP_ENTRA_TENANT=organizations`) or **this directory only** (set
   `DSP_ENTRA_TENANT` to the tenant ID).
2. Redirect URI, platform **Web**: `http://127.0.0.1:<port>/api/providers/azure-devops/callback`. The portal refuses
   `http` loopback IPs in the text box: add it in the **Manifest** (`web.redirectUris`, or `replyUrlsWithType` with
   `"type": "Web"` in the legacy format).
3. **API permissions** → Add a permission → **Azure DevOps** → **Delegated**: `vso.profile` and `vso.code` only. Do
   not add `user_impersonation` or any write scope. Grant admin consent if the tenant requires it.
4. **Certificates & secrets** → New client secret. Save the value, alone on one line, in
   `deploy/secrets/entra_client_secret`; note its expiry date and rotate it before then. Copy the **Application
   (client) ID** into `DSP_ENTRA_CLIENT_ID`.
5. `make up`. Sign in from the UI. Personal Microsoft accounts (MSA) are not supported by Entra for Azure DevOps: use
   a PAT (§9.7). Azure DevOps Server (on-premises) is not supported.

### 9.7 Personal access tokens (fallback)

- **GitHub:** fine-grained PAT, repository access limited to the repositories to analyse, `Contents: Read-only`
  (`Metadata: Read-only` is added automatically). Organizations may require approval or block such tokens.
- **Azure DevOps:** PAT for one organization with the `Code (Read)` scope only.
- The UI sends it once in a JSON body (`POST /api/providers/<github|azure-devops>/pat`, with `organization` for Azure
  DevOps). The backend checks it with one read call and keeps it in the session's memory only.

### 9.8 Disconnecting and revoking

Disconnecting (or the session ending) removes the token from the platform's memory. It does **not** revoke it at the
provider (ADR-033 item 6; RR-9, accepted by the owner): the token stays valid until it expires (GitHub user tokens 8 h, Entra access tokens
about 1 h). To revoke it:

- GitHub App: GitHub → Settings → Applications → **Authorized GitHub Apps** → Revoke. PAT: delete it in Developer
  settings.
- Entra: remove the app's consent from your account (My Apps) or ask the tenant administrator. Azure DevOps PAT:
  User settings → Personal access tokens → Revoke.

### 9.9 Error codes

| Code | Meaning | Action |
|---|---|---|
| `SESSION_REQUIRED` (403) | No valid session (first request, expiry or backend restart) | Reload the UI |
| `CANONICAL_ORIGIN_REQUIRED` | Sign-in started from another host name (`localhost`) | Open `http://127.0.0.1:<port>` |
| `PROVIDER_NOT_CONFIGURED` | Client ID or secret missing | §9.5 / §9.6 |
| `PROVIDER_NOT_CONNECTED` / `PROVIDER_SESSION_EXPIRED` (401) | No token in this session, or the provider refused the refresh | Sign in again |
| `PROVIDER_AUTH_FAILED` (401) | The provider rejected the token | Sign in again or replace the PAT |
| `PROVIDER_UNREACHABLE` / `PROVIDER_ERROR` (502) | Network failure or unexpected answer from the provider | Retry; check the host's connectivity |
| `OAUTH_DENIED`, `OAUTH_STATE_INVALID`, `OAUTH_CALLBACK_INVALID`, `OAUTH_EXCHANGE_FAILED` | Sign-in cancelled, expired (10 min), started in another session, or refused by the provider | Start the sign-in again from the same browser |
| `EGRESS_HOST_NOT_ALLOWED` | Git host outside `DSP_EGRESS_GIT_HOSTS` | Add the host if it is trusted |
| `GIT_URL_INVALID` / `GIT_REF_INVALID` | URL or branch not accepted | Use an HTTPS URL without credentials; a plain branch or tag name |
| `UPLOAD_NOT_FOUND` / `TOO_MANY_UPLOADS` | Upload expired, used, from another session, or 8 pending | Upload again / start or discard pending analyses |
| `LOCAL_SOURCE_NOT_FOUND` / `LOCAL_PATH_INVALID` / `LOCAL_SOURCE_NOT_READ_ONLY` | Unknown alias, refused path, or writable mount | §9.4 |
