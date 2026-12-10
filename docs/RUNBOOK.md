# Runbook (draft, Phase 05)

> Installation and operation of the platform. Scope: Phases 01–05 (Docker foundation, scan engine, the five real
> tools, the sources of §9 and the results and reports of §10; the web UI for both arrives in Phase 06). Linux,
> Windows + Docker Desktop and Windows + Docker Engine inside WSL2. Remote deployment (VPS/Azure, SSH tunnel) is
> completed in Phase 07.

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
| Start with the test overlay (synthetic analyses, 60 s retention) | `make up-test` — test/validation only |
| Engine and report integration checks | `make test-int` (needs `make up-test`; restarts the dsp scanner and backend containers once each; the report stages export 10,000-finding analyses, §10.5) |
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

- `vm.max_map_count` (H-07). On the development workstation Docker Desktop's VM reported 1048576 with no host change
  (Phase 01 report), which meets the requirement. The value is not guaranteed to persist: on 2026-12-09 the same VM
  reported 1048576 before a Windows reboot and 262144 after it, and the preflight blocked a local rebuild (Phase 05
  report §10.13). The cause is not established. Hypothesis, not tested: one VM runs every WSL 2 distribution
  ([Advanced settings configuration in WSL][wsl-config]), so these kernel settings apply to all of them, and the
  earlier 1048576 may have been set by another WSL distribution's sysctl settings, not by Docker Desktop
  (`fs.file-max` changed in the same interval, from 9223372036854775807 to 493217).
  - Check before every start: `make preflight` (without make: `bash deploy/scripts/preflight.sh`). It only reads the
    value and fails below 524288.
  - Restore (owner action). Elastic documents these methods for Docker Desktop's WSL 2 backend ([Configure
    Elasticsearch Docker images in production][elastic-docker-wsl]), shown here with this platform's value; none was
    tested on this workstation:
    - until the next restart of Docker Desktop or WSL: `wsl -d docker-desktop -u root`, then
      `sysctl -w vm.max_map_count=524288`;
    - on Windows 11 or on Windows 10 22H2 with the Microsoft Store WSL: append `vm.max_map_count = 524288` to
      `/etc/sysctl.conf` inside the `docker-desktop` distribution (opened with `wsl -d docker-desktop -u root`).
      The page does not say whether the value survives a restart of WSL or Docker Desktop, or an update;
    - persistent for every WSL2 VM, on older WSL versions that ignore `/etc/sysctl.conf`: in
      `%UserProfile%\.wslconfig`, under `[wsl2]`, `kernelCommandLine = "sysctl.vm.max_map_count=524288"`, applied
      with `wsl --shutdown`.
  - The platform never changes this value; run the preflight again afterwards.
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

[elastic-docker-wsl]: https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-prod
[wsl-config]: https://learn.microsoft.com/en-us/windows/wsl/wsl-config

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
| PDF export answers `500 EXPORT_FAILED` for a large analysis | The PDF child reached the backend's 512 MiB limit (OOM kill), its CPU limit, or failed to render (§10.3) | Use the HTML or JSON export; `oom_kill` in the backend's `memory.events` tells a memory kill apart (§10.3). The OOM killer normally picks the child, so the API and the retained results stay up; this is not absolute (§10.3, H-33, RR-11) |
| The backend restarted during a PDF export; the retained analyses and the sessions are gone | The OOM killer picked the API instead of the PDF child: possible when the API alone already holds about the whole 512 MiB (§10.3, RR-11) | Run the analyses again; export very large analyses as HTML or JSON. The owner accepted this risk on 2026-12-09 on condition that H-33 holds on the reference host (Phase 08; RR-11); no limit is changed until then |
| A PDF child is still listed while no PDF export is in progress, or more than one is listed | A child left behind, a residual case (§10.3, PDF children; RR-10; RR-12, accepted by the owner with the §10.3 check) | Restart the backend; this also drops the sessions and every retained analysis |
| A report download ends failed or incomplete | The analysis was discarded or expired during the transfer (the purge aborts it), or the connection dropped | If the analysis is still listed (`GET /api/analyses`), export again; otherwise its results are gone |
| Export answers `410` or `404` for an analysis that existed minutes ago | The 60-minute retention ended (an export does not extend it) or the analysis was discarded | Run the analysis again and export within the window (`retention_seconds_left`, §10.1) |
| The PDF lists fewer findings than the analysis has | More than 10,000 findings: the PDF lists the 10,000 most severe and says so in a banner (§10.2) | Use the HTML or JSON export, which list every finding |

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

## 10. Results and reports (Phase 05)

The results views and the export menu of the web UI arrive in Phase 06. Until then, results and reports are available
through the API on the platform origin, `http://127.0.0.1:<port>` (a browser's address bar or any HTTP client;
remotely through the SSH forward of §3). All of these endpoints are side-effect-free `GET`s (ADR-024): they need no
session, no `X-DSP-Request` header and no `Origin`. `GET /api/analyses` lists the retained analyses and their IDs;
`GET /api/scanners` lists the tool IDs.

### 10.1 Endpoints

| Endpoint | Returns |
|---|---|
| `GET /api/analyses/{id}/summary` | Everything except the findings: classification, notice, limitations, tool statuses, coverage, inventory, source descriptor, vulnerability DB, SonarQube (`sonarqube_url`, the live link while retained), totals and `retention_seconds_left` |
| `GET /api/analyses/{id}/findings` | One page of the filtered, sorted findings, with the total and the counts (severity, kind, category, tool, suppressed, multi-tool) of the whole filtered set (parameters below) |
| `GET /api/analyses/{id}/tools/{tool}` | One tool's status, its coverage rows and the totals of its findings |
| `GET /api/analyses/{id}/export/json` | The report as JSON (language-neutral), valid against schema v1 |
| `GET /api/analyses/{id}/export/html?lang=en` (or `lang=pt-BR`) | The report as one self-contained HTML file: no script, no external URL, readable offline |
| `GET /api/analyses/{id}/export/pdf?lang=en` (or `lang=pt-BR`) | The report as PDF, bounded (§10.2, §10.3) |
| `GET /api/report-schema/v1` | The JSON Schema of the JSON export (`$id` `urn:dsp:schema:report:v1`; same content as `shared/schemas/report-v1.schema.json`) |

`lang` defaults to `en`. `/findings` parameters: `severity` (`critical`, `high`, `medium`, `low`, `info`), `kind`
(`VULNERABILITY`, `BUG`, `CODE_SMELL`, `SECURITY_HOTSPOT`, `VULNERABLE_DEPENDENCY`, `MISCONFIGURATION`, `SECRET`,
`LICENSE`), `category` (`SAST`, `SCA`, `SECRETS`, `IAC`, `QUALITY`) and `tool` take several values by repeating the
parameter (at most 16 tools); `suppressed` and `multi_tool` take `true` or `false`; `cwe` takes one ID (`CWE-79`);
`path` a path prefix; `q` a case-insensitive text (at most 200 characters) searched in the title, the path and the
rule IDs. `sort` is `severity` (default, most severe first), `path`, `tool`, `kind` or `title`, with `order=asc`
(default) or `desc`. `offset` and `limit` page the result (`limit` 100 by default, at most 500). The order is
deterministic, so consecutive pages do not overlap.

### 10.2 What an export is

- **Built on request, never stored.** Each export is generated from the analysis in memory and streamed to the client
  (`Content-Disposition: attachment`, `Cache-Control: no-store`, `X-DSP-Report-Schema: 1`). No file is written in
  any container, and nginx does not buffer it to disk (FR-EXP-05). The downloaded file is the only copy and is outside
  the platform's retention and purge: keep and delete it as you would the analysed code.
- **Only while the analysis is retained.** Every terminal analysis (`COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`) is
  retained for 60 minutes, then purged; Discard purges it at once. An export never extends the window: check
  `retention_seconds_left` before a large PDF. A purge stops every export of the analysis: a PDF render is killed and
  a transfer in progress is aborted, so the download ends incomplete, never as a complete file. New exports then get
  `410 ANALYSIS_DISCARDED` until the cleanup is confirmed, and `404 ANALYSIS_NOT_FOUND` after it.
- **The purge, not the expiry time, ends access** (observed behaviour in Phase 05; it changes in Phase 06). The purge
  runs at the first retention pass after the expiry, and the pass runs every 5 s. Until then an expired analysis is
  still served, its results and its exports, up to about 5 s after the expiry plus the time the passes spend purging
  other analyses (about 0.35 s each with a SonarQube cleanup), while `retention_seconds_left` reads 0: the platform
  does not check the expiry time on each request. This is within FR-RET-01 (gone by the expiry + 30 s). In a CI run
  a complete PDF was delivered 3.3 s after the expiry and a JSON export 3.4–3.6 s after it. Do not rely on this
  grace: the owner decided on 2026-12-09 that retention fails closed at the expiry, refusing every request from the
  expiry time. This is to be implemented on the Phase 06 branch under a new ADR-036 and is not implemented yet
  ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.15, §14 and its gate addendum, §15).
- **Client gone.** A PDF sends no byte until its layout is done. If the client disconnects meanwhile, the PDF child is
  killed (the connection is probed every 0.5 s; in six local runs, no child was left 1.6 s, 2.3 s, 2.3 s, 1.5 s,
  1.7 s and 1.5 s after the client left) instead of holding the PDF slot until the render or the timeout ends.
- **Filenames.** `dsp-report-<id12>.json`, `dsp-report-<id12>-<lang>.html` and `dsp-report-<id12>-<lang>.pdf`, where
  `<id12>` is the first 12 characters of the analysis ID (for example `dsp-report-3f9c0a1b2d4e-pt-BR.pdf`).
- **Content.** Classification, limitation notice, limitations, tool statuses and coverage come before the findings
  (FR-COV-03), with the source descriptor (no credential field exists), the tool versions, the vulnerability DB
  (schema version, date, download time, digest, age; FR-RES-07) and the timestamps. Text is masked as in the views.
  Exports carry no SonarQube link (the project is deleted with the analysis) and keep only `https:` references.
- **PDF.** At most 10,000 findings, the most severe first (every export orders the findings by severity, then path,
  then line); above that a banner states how many of how many it lists. Each finding is a short entry (severity and
  title, location, kind, tools and rules, CWE/CVE, package); rule descriptions are printed once in an appendix (at
  most 300, each cut at 600 characters). The HTML and JSON exports always carry every finding and every description
  in full.

### 10.3 Limits and memory

| Limit | Value | Beyond it |
|---|---|---|
| Export rate (one bucket for all clients) | 20 per minute, burst 10 | `429 RATE_LIMITED` |
| Exports in progress | 4, of which 1 PDF (its slot is held from the start of the layout to the end of the transfer) | `429 EXPORT_BUSY` |
| Findings listed in a PDF | 10,000 | Banner in the PDF; the HTML and JSON list all |
| PDF layout | 120 s wall clock | `503 EXPORT_TIMEOUT` |
| PDF child | 150 s of CPU, 4 GiB of address space, 256 open files, no data written into a file, no core dump | `500 EXPORT_FAILED` |
| PDF input | 256 MiB of print HTML | `500 EXPORT_TOO_LARGE` |
| Findings per page | 500 | `422 INVALID_REQUEST` |

**Memory.** The PDF is rendered by a short-lived child process inside the backend container, so it shares the
backend's 512 MiB limit with the API and the retained results (ADR-035 item 5). A 10,000-finding PDF comes close to
that limit. Local measurements on a development workstation (Docker Desktop on WSL2, 4.73 GiB VM, 2026-12-09), not
a validated bound (H-33). Outside the stack, with one CPU, four renders took 34.6 s (the first; its cause is not
established), 19.9 s, 20.5 s and 23.1 s, with a child peak RSS of 309 MiB (parent 114 MiB). On the running stack (test
overlay, six runs), the PDF export took 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s, and the backend cgroup's
`memory.peak` reached 461 MiB, 481 MiB, 487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB, with no OOM kill. That peak
counts from the container's start and includes the page cache, with up to two 10,000-finding analyses retained. Runs
3–6 ran after a host reboot, in the same restarted backend container, so each of their peaks covers the earlier ones;
all six used the same images, whose backend code equals commit `ab06d52` except docstrings and comments in
`backend/app/reporting/pdf.py`. Locally the margin is gone: run 6's stage-2 reading showed the cumulative peak at the
limit, and `memory.events` counted 54 limit hits (`max`) and no OOM kill (`oom_kill` 0), while `memory.current` read
220–245 MiB between renders. Repeated 10,000-finding exports in one long-lived container therefore took the backend
to its limit at some point (when is not recorded); at the limit the kernel reclaims memory and an OOM kill becomes
possible (see below). In CI (commit `ab06d52`, `int` group of
heavy-tests runs 48315991609 and 48317876620, GitHub-hosted runner with 4 CPUs and 15 GiB, the backend at its own
limits), the PDF export took 16.6 s in both runs, with `memory.peak` 434 MiB and 435 MiB and no OOM kill (78 and
77 MiB of margin); on commit `3ee9225` (run 48367007105), 9.6 s and 435 MiB; on the gate commit `684d09d` (runs
48383551116 and 48385449012), 9.8 s and 10.2 s and 435 MiB, no OOM kill (Phase 05 report §9, §10.15 and its gate
addendum). The reference host is Phase 08 (H-33; the owner's condition for RR-11).

If the limit is reached, the kernel's OOM killer normally picks the PDF child, whose `oom_score_adj` is 1000 from the
start of `choom`, before Python runs in it: the PDF export fails with `500 EXPORT_FAILED`, and the API, the sessions
and the retained results stay up. Use the HTML or JSON export for that analysis. This preference is not absolute, and
no test in the repository exercises an OOM kill (H-33, RR-11). The kernel weighs each process by the memory it uses
(resident pages and page tables) plus the points its `oom_score_adj` adds (1000 adds about the whole limit in pages),
so an API that alone already holds about the whole 512 MiB can still be the victim. Local measurements during a
review, not validated bounds: with about 0.8–1.5 MiB free before the child started, the API was killed in 4 of 38 runs
although the child was already at 1000; with 2 MiB free or more, in none of 74 runs. If the API is killed, the backend
container stops and Docker restarts it (`restart: unless-stopped`; derived from the restart policy, not measured:
H-35): the sessions and every retained analysis are lost, as after any backend restart. A child that runs injected
code (a renderer defect) can also undo the preference (SECURITY §5.6, THREAT-MODEL T-44, RR-10).

To tell a memory kill of the child apart, read `oom_kill` (kills since the container started) in
`docker exec "$(docker compose -p dsp ps -q backend)" cat /sys/fs/cgroup/memory.events`; its `max` line counts the
times the backend reached its limit since it started. A kill of the API is
expected to show as a backend restart instead (H-35), counted by
`docker inspect -f '{{.RestartCount}}' "$(docker compose -p dsp ps -q backend)"`. The platform changes neither the
backend's limit nor its OOM score: the owner accepted RR-11 on 2026-12-09 on condition that H-33 holds on the
reference host (Phase 08), with no compose change until then.

**PDF children.** A PDF export runs one child process in the backend container while the PDF is laid out and
streamed; at most one runs at a time. Its command line contains `app.reporting.pdf_child` from its start, also while
the process is still `choom` or `prlimit`, whose command lines carry the whole command (for an instant, while one
program `exec`s the next, it can read as empty). To list them:

```
docker exec "$(docker compose -p dsp ps -q backend)" sh -c 'grep -ls "app\.reporting\.pdf_chil[d]" /proc/[0-9]*/cmdline'
```

It prints one `/proc/<pid>/cmdline` per child and nothing when none runs (the `[d]` keeps the command from matching
itself). A child listed while no PDF export is in progress, or more than one child listed at any time, is not expected.
Two residual cases can leave one behind (SECURITY §5.6, THREAT-MODEL T-43 and T-44): asyncio failing to register a
child it has just started (RR-12; that export answered `500 EXPORT_FAILED`; the child waits for an input it never
receives, so it holds no report data), or a child that runs injected code and detached a process from its process
group, which then outlives the export with the print HTML in its memory and the backend's access (RR-10, H-35; such a
process can also change its command line or `exec` another program, so the listing can miss it). Each child of the
first case holds about 58 MiB of the backend's 512 MiB (resident memory measured in a review, not a validated bound)
and one of its 128 pids until the backend restarts. Such children add up, since the export that left one frees its
PDF slot: later PDF exports can leave more while the cause persists (derived, not measured). Restart the backend
(`docker restart "$(docker compose -p dsp ps -q backend)"`) when more than one child is listed, or one while no PDF
export is in progress: this removes them, and also drops the sessions and every retained analysis. This check is the
condition of the owner's acceptance of RR-12 (2026-12-09). For the second case the owner did not accept RR-10 as it
is: an orphan sweep after each PDF job, `prctl(PR_SET_DUMPABLE, 0)` in the API and the PDF child under the Landlock
launcher are planned for Phase 07 and are not implemented yet.

### 10.4 Error codes

| Code | Meaning | Action |
|---|---|---|
| `ANALYSIS_NOT_FINISHED` (409) | The analysis has not reached a terminal state | Wait for it (`GET /api/analyses/{id}`) |
| `ANALYSIS_DISCARDED` (410) | Discarded or expired: the results are gone, the cleanup is not confirmed yet (`detail`). Also the answer of a PDF export whose analysis is discarded or expires before its first byte (while it is prepared, its child starts or lays it out): the child is killed. A transfer already under way is aborted instead (§10.2) | Nothing to export; run the analysis again. Cleanup: §7 |
| `ANALYSIS_NOT_FOUND` (404) | Unknown ID, or purged with its cleanup confirmed | Same |
| `TOOL_NOT_FOUND` (404) | `/tools/{tool}`: the tool is not part of this analysis | Use an ID from the summary's tools or `GET /api/scanners` |
| `RATE_LIMITED` (429) | More than 20 exports a minute (burst 10), all clients together | Wait and retry; look for a script or a loop |
| `EXPORT_BUSY` (429) | 4 exports already in progress, or a PDF export already in progress (its layout or its transfer) | Retry when it ends (a PDF layout is stopped after 120 s) |
| `EXPORT_TIMEOUT` (503) | The PDF layout did not finish within 120 s | Use the HTML or JSON export; retry on a less loaded host |
| `EXPORT_CANCELLED` (503) | The client disconnected during the PDF layout (the connection is probed every 0.5 s): its child was killed before the first PDF byte. A Discard or an expiry answers `410` instead | Retry |
| `EXPORT_FAILED` (500) | The PDF child failed or could not start: render error, CPU or address-space limit, memory limit (OOM kill), a spawn the system refused (pids or memory limit), a missing or failing `choom` or `prlimit`, or a child unable to confine itself (fail closed) | Use the HTML or JSON export; check `oom_kill` (§10.3). If every PDF export fails, check that the backend image has `/usr/bin/choom` and `/usr/bin/prlimit` (util-linux, VERSIONS.md) |
| `EXPORT_TOO_LARGE` (500) | The print HTML exceeds 256 MiB | Use the HTML or JSON export |
| `INVALID_REQUEST` (422) | Unknown format, language, filter or sort value, or a page above 500 | Fix the parameters listed in `fields` (absent when the `tool` filter is refused: at most 16 valid tool IDs) |

### 10.5 Checks

Implemented; tests: `backend/tests/test_reporting.py`, `test_report_api.py` and `test_report_xss.py` (in
`make check`): ST-XSS-02…04, ST-SEC-01/02, FT-COV-03; the export limits of §10.3 (rate limit, 4 exports, 1 PDF, the
PDF cap with its banner, the rule appendix); the PDF child's confinement as it is started (OOM score, rlimits and
environment read from `/proc`, in force from the moment Python runs in it) and its fail-closed starts; Discard,
expiry, client gone and cancellation during a PDF export. Also the five report stages of `make test-int`
(`deploy/tests/report_check.py`: queries and JSON/HTML exports; a 10,000-finding PDF with its time, the backend's
memory, no file written and the retention not extended; a client gone during the layout; a discard and an expiry
during a PDF export). Not tested in the repository: an OOM kill at the memory limit (H-33, RR-11; the OOM-preference
figures in §10.3 are local review measurements, and its CI figures show no OOM kill), the CPU, address-space and
open-file limits being reached (only checked as set), and the residual cases of a PDF child (SECURITY §5.6; RR-10,
RR-12). The results per commit, including the CI heavy groups, are in the
[Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).
