# Phase 04 — Source Providers: Implementation Report

> **Context**
> - Date: 2026-12-08. Phase 04 started automatically after the Phase 03 technical gate, as the owner's
>   "Phase 03 & Phase 04" brief directs (§8–9). Phase 05 has not started.
> - Branch `feat/phase-04-source-providers`, draft PR #1 to `main` (not merged). Evidence commit **`14848b6`**; later
>   commits on the branch change only the harness and this report, and the PR records the final run on its head.
> - Author: AI assistant, for owner review.
> - Scope: the brief's sections 9–18 (Phase 04) and the global constraints (§19–24).

> **How the results were produced**
> - Every result in §6–§9 comes from **one commit, `14848b6`**: the fast CI and the heavy groups on GitHub-hosted
>   runners (ADR-034), plus `test-browser` and `test-perf` on the workstation, which ADR-034 keeps local. Each runner
>   and the workstation built the images from that commit. Two earlier local rounds are not used to approve anything:
>   the rehearsal (`reports/local/phase04/rehearsal/`) and a local consolidated round (`reports/local/phase04/final/`,
>   §10.7). Both found defects that are fixed (§10.6).
> - CI runs: fast CI `48162676859`; heavy `48164750395` (`int`) and `48166437929` (`all`).
> - Runners: `ubuntu-24.04`, kernel `7.0.0-1020-azure`, 4 CPUs, 15.6 GiB, 3 GiB swap, cgroup v2, Docker 28.0.4, Landlock
>   ABI 8 (measured by the runner probe; H-32 confirmed).
> - Workstation: Windows 11, Docker Desktop with Engine 29.7.2, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, Docker
>   VM with 4.73 GiB of memory (WSL default), Landlock ABI 7.
> - Raw logs: CI logs and diagnostics artifacts (7 days) on GitHub; local logs in `reports/local/phase04/` (git-ignored).
> - **Fixtures.** Synthetic only: generated ZIP archives, the committed local-source fixture
>   (`deploy/tests/fixtures/local-source`), random canary credentials and synthetic OAuth identifiers in the unit
>   tests. **One exception, disclosed in §10.2:** the Git URL check clones GitHub's public sample repository
>   `octocat/Hello-World` (one README) read-only, without credentials, and sends a random canary credential to a
>   repository name that does not exist. `make test-sources NETWORK=0` leaves both out.
> - No real provider account, registration, tenant or credential was created or used.

> **Shared host**
> - Port 3100 for the main stack (`DSP_PUBLIC_PORT=3100`) and a disposable project `dspgate` on 3101 for the gate test.
> - No foreign container was stopped, restarted or changed. No Windows, WSL2 or Docker Desktop setting was changed.

## 1. Executive summary

- **All five sources work end to end where they can be tested without real registrations:** ZIP upload, local
  directory and Git URL, through the API on the running stack. GitHub and Azure DevOps are implemented, and verified
  against faithful fakes, with MSAL offline. Their real registrations (ST-PRV-03, H-11…H-14) need the owner (§10.1).
- **Commit `14848b6`:** fast CI green (`make check` and the Gitleaks history scan). Heavy groups green: `sec`,
  `tools`, `sources` and `gate`. `int` was green alone (152/152) and had one check fail in the `all` run (SSE window,
  a test defect fixed in the next commit, §10.6). `test-browser` and `test-perf` green locally.
- **Defects found and fixed by validation:**
  - product: contract round trip, upload left in the scanner, coverage of unfetched Git content, a silent SonarQube
    result-fetch failure;
  - test harness: empty-ZIP expectation, SSE window, browser port file on Windows, log time windows.
- **Open owner decisions:** RR-9, ADR-033, and the provider registrations.
## 2. Implementations

### 2.1 Browser sessions (brief §14, task 1)

- `backend/app/sessions/store.py`: in-memory store. Session ID of 256 bits from `secrets.token_urlsafe(32)`, only in
  the `dsp_session` cookie: `HttpOnly; SameSite=Lax; Path=/`, without `Secure` (plain http on loopback, ADR-015).
- Expiry: 8 h idle, 24 h absolute. At most 32 sessions (least recently used evicted). A backend restart drops every
  session and token (by design; nothing on disk).
- Pending OAuth flows: `state` + PKCE verifier, single use, 10 minutes, at most 4 per session, bound to the session
  that started them. The ID is rotated after every successful callback (session fixation).
- Request guard (ADR-024 extended): every JSON write and the upload need a live session (`SESSION_REQUIRED`), except
  `POST`/`DELETE /api/session`. Uploads (at most 8 pending) are bound to the session that made them.
- Tokens are registered with the redacting logger while held and removed from it when dropped.
- `POST /api/session` is rate-limited (`auth`, 20/min); listings have their own bucket (`listings`, 60/min).

### 2.2 GitHub (brief §10, task 2)

- GitHub App user authorization: web flow with `state` and PKCE S256 (`allow_signup=false`), token exchange and
  refresh with rotation (refresh 120 s before expiry). A refused refresh drops the token (`PROVIDER_SESSION_EXPIRED`,
  401); an unreachable provider keeps it (502).
- Listing: installations → repositories → branches, paginated, every name validated (hostile names dropped,
  ST-INJ-03).
- Read-only client (`backend/app/providers/http.py`, standard library): fixed `(method, host, path)` rules checked
  before connecting; `GET` only on `api.github.com` read paths, `POST` only to the token endpoint. No redirect, no
  proxy from the environment, certificate verification, bounded bodies (ST-PRV-01).
- Fine-grained PAT fallback, checked with `GET /user`, held in memory only.
- Clone: `https://github.com/<owner>/<repo>.git` with Basic `x-access-token:<token>` through `GIT_ASKPASS`.
- Permissions requested from the operator's registration: `Contents: Read-only`, `Metadata: Read-only` (RUNBOOK
  §9.5). Nothing else.

### 2.3 Azure DevOps through Microsoft Entra ID (brief §11, task 3)

- MSAL 1.39.0 `ConfidentialClientApplication`, authorization code + PKCE S256, `response_mode=query` (ADR-033
  item 4), `instance_discovery=False`, authority `organizations` or one tenant. The legacy Azure DevOps OAuth is not
  used.
- Scope `499b84ac-1321-427f-aa17-267ca6975798/.default` (plus the OIDC scopes MSAL adds): the token can carry only
  what the registration grants (`vso.profile` + `vso.code`, RUNBOOK §9.6). Verified offline with the real MSAL: one
  host, two calls (OpenID configuration, token endpoint), nonce and state checks.
- MSAL gets the platform's allowlisted client as `http_client`, so it cannot reach another host or method.
- Listing: profile → accounts (organizations) → repositories → refs (`heads/`), names validated.
- Clone: `https://dev.azure.com/<org>/<project>/_git/<repo>` with the Entra token as a bearer `extraHeader` (H-11),
  or an Azure DevOps PAT (`Code (Read)`) as Basic.
- MSA accounts and organizations that block third-party OAuth use the PAT fallback (H-14, RUNBOOK §9.7).

### 2.4 Git URL (brief §12, tasks 4 and 7)

- Validation in the backend and again in the scanner: `https` only, host on `DSP_EGRESS_GIT_HOSTS` (default
  `github.com,dev.azure.com`; `EGRESS_HOST_NOT_ALLOWED` before any window), no userinfo, port, query or fragment,
  restricted path characters, metadata and literal IPs refused (SSRF, `GIT_URL_INVALID`).
- The gateway resolves DNS itself, refuses non-public addresses and pins the IP it validated (Phase 02, defeats DNS
  rebinding). The acquisition window is opened for that one host for at most 600 s and closed, with every tunnel
  confirmed terminated, before `SCANNING`.
- Hardened git 2.47.3 as a confined process: platform configuration only (no hooks, templates, symlinks, submodules,
  redirects, credential helper; `fsckObjects`), git-lfs not installed and smudge skipped, `--no-tags
  --single-branch --no-recurse-submodules`, `--depth 1` or `--depth 500` for the history scan, `--separate-git-dir`.
- Credential (optional for a Git URL, from the session for providers): never in the URL, argv or a file. Basic via
  `GIT_ASKPASS` reading two variables of the git process; bearer via `GIT_CONFIG_*`.
- The stored analysis request is stripped of the credential; the resolved source is dropped once the job exists.
- Size: `RLIMIT_FSIZE` at twice the quota, a watchdog and a final check (ADR-033 item 7). Timeout 540 s.
- git's messages are never shown: stable codes (`GIT_AUTH_FAILED`, `GIT_REPO_NOT_FOUND`, `GIT_REF_NOT_FOUND`,
  `GIT_NETWORK_FAILED`, `WORKSPACE_CAPACITY_EXCEEDED`).
- Gitleaks history scan: `GIT_ATTR_SOURCE` = empty tree, so `.gitattributes` cannot hide files (ADR-033 item 8).
- Content a clone never fetches (submodules, LFS objects) is counted and listed in the analysis limitations
  (§10.6).

### 2.5 Local directories (brief §13, task 5)

- Nothing mounted by default. The operator writes `deploy/compose.local-sources.yaml` from the committed example:
  read-only binds at `/mnt/sources/<alias>`; the deploy scripts add it automatically. Rules against home
  directories, SSH keys and credential stores are in the example and RUNBOOK §9.4.
- The scanner lists aliases (`GET /local-sources` → `GET /api/sources/local`, aliases only, never host paths).
- The copy helper runs confined (Landlock: read the alias, write the workspace): relative path validation, no start
  path through a link, containment, links and special files skipped and counted, a writable alias refused
  (`LOCAL_SOURCE_NOT_READ_ONLY`), limits 100,000 entries, 1 GiB, depth 64.

### 2.6 ZIP upload (brief §14–15, task 6)

- Upload (Phase 02 streaming) now bound to the session. The extractor (`scanner/engine/sources/extract.py`) runs
  confined, never uses `extractall`, and enforces: 200 MiB archive, 1 GiB extracted (counted while writing),
  100,000 entries, ratio 100:1 for the archive and per entry above 1 MiB (ADR-033 item 1), depth 64, path 512
  characters; rejects traversal, absolute and drive paths, backslashes, NUL, links, devices, encrypted entries,
  duplicates; nested archives are not opened. The intake archive is deleted right after extraction.
- An upload the job never took (job refused, scanner unreachable, analysis cancelled first) is deleted when the
  analysis ends (§10.6).

### 2.7 Disconnect and provider endpoints (task 8)

- `POST /api/providers/{id}/login` (canonical origin `127.0.0.1:<port>` only), `GET /api/providers/{id}/callback`
  (303 to a fixed UI route), `POST /api/providers/{id}/pat`, `POST /api/providers/{id}/disconnect`,
  `GET /api/providers` and the listing routes.
- Disconnect forgets the tokens. It does not revoke them at the provider (ADR-033 item 6, RR-9).

## 3. Files modified

Phase 04 only (the Phase 03 files are in that report).

| Area | Files |
|---|---|
| Sessions | `backend/app/sessions/` (new), `backend/app/core/guards.py`, `backend/app/core/logging.py` |
| Providers | `backend/app/providers/` (new: `http.py`, `common.py`, `github.py`, `azure_devops.py`, `service.py`), `backend/app/api/providers.py` (new) |
| Backend wiring | `backend/app/main.py`, `backend/app/api/routes.py`, `backend/app/analyses/manager.py`, `backend/app/core/config.py`, `backend/app/internal/scanner.py`, `backend/app/coverage/matrix.py` |
| Backend build | `backend/pyproject.toml`, `backend/requirements.lock`, `backend/requirements-dev.lock`, `backend/Dockerfile` (90 % floor on sessions and providers) |
| Scanner sources | `scanner/engine/sources/` (new: `extract.py`, `git.py`, `localcopy.py`), `scanner/engine/jobs.py`, `scanner/engine/uploads.py`, `scanner/engine/worker_api/app.py`, `scanner/engine/inventory.py`, `scanner/engine/adapters/gitleaks.py`, `scanner/engine/config.py` |
| Scanner build | `scanner/Dockerfile` (git pinned; 90 % floor on `engine/sources`), `scanner/tools/git/gitconfig`, `scanner/tools/git/askpass.sh` |
| Contracts | `shared/dsp_common/contracts.py` (`SourceSpec` kinds, `GitCredential`, `LocalSourceList`, `ProviderPatRequest`), `shared/schemas/*.schema.json` (regenerated) |
| Deploy | `deploy/compose.yaml`, `deploy/compose.test.yaml`, `deploy/compose.local-sources.example.yaml` (new), `deploy/scripts/lib.sh`, `deploy/scripts/bootstrap.sh`, `deploy/scripts/net-check.sh`, `deploy/secrets/README.md`, `.gitignore`, `Makefile` (`test-sources`) |
| Harness | `deploy/tests/sources_check.py` (new), `deploy/tests/fixtures/local-source/` (new), `deploy/tests/engine_check.py` (session-aware client), `deploy/tests/tools_check.py` (ST-SQ probes), `deploy/tests/sq_probe_anon.py`, `deploy/tests/sq_probe_scope.py` (new) |
| Tests | backend: `test_sessions.py`, `test_providers.py`, `test_provider_routes.py`, `provider_fakes.py` (new), `conftest.py`, `test_api.py`, `test_manager.py`, `test_findings.py`; scanner: `test_sources_extract.py`, `test_sources_git.py`, `test_sources_jobs.py`, `test_sources_localcopy.py` (new), `test_contracts.py`, `test_workspace.py`, `test_jobs.py` |
| Docs | `docs/DECISIONS.md` (ADR-033), `docs/THREAT-MODEL.md`, `docs/SECURITY.md`, `docs/RUNBOOK.md` (§9), `docs/ARCHITECTURE.md`, `docs/COVERAGE-MATRIX.md`, `docs/TESTING-STRATEGY.md`, `docs/IMPLEMENTATION-PLAN.md`, `docs/ROADMAP.md`, `README.md`, `CLAUDE.md`, `VERSIONS.md`, this report |

## 4. Versions, dependencies and licensing

| Component | Version | Pin | Licence | Notes |
|---|---|---|---|---|
| msal | 1.39.0 | `backend/requirements.lock` (hashes) | MIT | Approved by ADR-010/ADR-020. Uses the platform's `http_client` |
| pyjwt, cryptography, cffi, pycparser | 2.15.1, 50.0.2, 2.1.1, 3.12 | hashes | MIT; Apache-2.0 OR BSD-3-Clause; MIT-0; BSD-3-Clause | Required by MSAL |
| requests, urllib3, charset-normalizer, certifi | 2.34.2, 2.8.0, 3.5.3, 2026.11.20 | hashes | Apache-2.0; MIT; MIT; MPL-2.0 | Imported by MSAL, never used for a request here |
| git (scanner) | 2.47.3, Debian `1:2.47.3-0+deb13u1` | `ARG GIT_VERSION` | GPL-2.0 | Runs as a separate program; not linked |

Licences are as declared in the installed packages' metadata (read from the built images). MPL-2.0 (certifi) is a
file-level copyleft that applies only to modified files; the package is used unmodified. No GitHub or Microsoft SDK
other than MSAL was added; the GitHub client uses the standard library. No new container, network, privilege or
volume.

## 5. Implemented architecture

```
Browser ──cookie dsp_session──► nginx ──► backend ─┬─ SessionStore (memory: tokens, pending flows, uploads)
   ▲                                               ├─ ProviderService ── allowlisted HTTPS client ──egress──► api.github.com,
   └── 303 fixed route ◄── /api/providers/*/callback│                       (MSAL http_client)               login.microsoftonline.com,
                                                   │                                                        app.vssps.visualstudio.com, dev.azure.com
                                                   ├─ AnalysisManager: resolve(source) → git URL + credential (never stored)
                                                   │      └─ POST /jobs (core, ADR-027) ──► scanner worker
                                                   └─ EgressGateway :3128 ◄── CONNECT (window, one host, ≤ 600 s) ── git (confined)
scanner: extract (confined) │ localcopy (confined, /mnt/sources/<alias> read-only) │ git clone (confined) → tmpfs snapshot
```

- Provider kinds exist only in the backend; the scanner receives `git`, `upload` or `local`.
- No component, network, volume or privilege was added. The five containers are unchanged.
- New data flows and threats: THREAT-MODEL T-36…T-41 and its review log; decisions: ADR-033.

## 6. Tests executed

### 6.1 Runs on commit `14848b6`

| Group | Where | Result |
|---|---|---|
| Fast CI: `make check` | GitHub, run 48162676859 | success |
| Fast CI: Gitleaks, full history | GitHub, run 48162676859 | success (no leak; allowlist of 4 exact synthetic values) |
| `test-sec` (harden, net, swap, measure) | GitHub, run 48166437929 | 234 PASS, 0 FAIL |
| `test-int` (engine) | GitHub, run 48164750395 (alone) / 48166437929 (`all`) | 152 PASS, 0 FAIL / 150 PASS, 1 FAIL (SSE window, §10.6) |
| `test-tools` (five real tools) | GitHub, run 48166437929 | 122 PASS, 0 FAIL |
| `test-sources` (sessions, OAuth endpoints, ZIP, local, Git URL) | GitHub, run 48166437929 | 70 PASS, 0 FAIL |
| `test-gate` (fresh installation, fail closed) | GitHub, run 48166437929 | 36 PASS, 0 FAIL |
| `test-browser` (H-27/H-29) | workstation | all checks passed (Edge and Firefox) |
| `test-perf` (PT-02b, PT-03) | workstation | all checks passed |

With the SSE window fix, `test-int` passed in full on the workstation (same images, harness only). The confirmation
of every group on the branch head is recorded in PR #1.

### 6.2 Static checks and unit tests

`make check`, green in CI and locally:
- Compose config, Hadolint, ShellCheck, `nginx -t`, frontend tsc strict and Vite build;
- backend: Ruff, `mypy --strict`, **450 tests**, coverage **94 %** in the 90 % group (egress, analyses, findings,
  sessions, providers) and **91 %** overall (floor 80);
- scanner: Ruff, `mypy --strict`, **432 tests**, coverage **95 %** for `engine/sandbox` + `engine/sources` (floor 90)
  and **89 %** overall (floor 80).

### 6.3 Phase 04 tests by ID

| ID | What | Where | Result |
|---|---|---|---|
| ST-ZIP-01 | Zip Slip variants | `test_sources_extract.py`; `test-sources` (traversal on the stack) | Pass |
| ST-ZIP-02 | Links, special entries | `test_sources_extract.py` | Pass |
| ST-ZIP-03 | Ratio bomb, nested archives, ratio at its value | `test_sources_extract.py`; `test-sources` (32 MiB zeros) | Pass |
| ST-ZIP-04 | Entry count, extracted size, understated sizes, 200 MiB upload boundary | `test_sources_extract.py`, `backend/tests/test_multipart.py` | Pass |
| ST-ZIP-05 | Encrypted, unsupported method, non-ZIP, truncated, corrupt | `test_sources_extract.py`; `test-sources` (corrupt) | Pass |
| ST-ZIP-06 | Intake removed after extraction | `test_sources_jobs.py`; `test-sources` | Pass |
| ST-PATH-01…03 | Traversal, start path through a link, writable alias | `test_sources_localcopy.py`, `test_sources_jobs.py`; `test-sources` (unknown alias, traversal, read-only probe) | Pass |
| ST-LINK-01/02 | Links in a clone are plain files; local links skipped | `test_sources_git.py`, `test_sources_localcopy.py` | Pass |
| ST-INJ-01/02 | Malicious refs and URLs; no user value becomes an option | `test_sources_git.py`, `backend/tests/test_providers.py`, `test_provider_routes.py` | Pass |
| ST-INJ-03 | Hostile provider-returned names | `test_providers.py`, `test_provider_routes.py` | Pass |
| ST-EXEC-01…03 | No hooks, filters, LFS, submodules run or fetched (hostile repository, confined clone) | `test_sources_git.py` | Pass |
| ST-WEB-06 | Callback: missing, reused, expired, foreign `state`; extra or oversized parameters; provider errors | `test_provider_routes.py` (11 cases + session binding + expiry); `test-sources` (forged callback, provider error) | Pass |
| ST-WEB-07 | Valid flow: session rotated, fixed redirect, query absent from logs | `test_provider_routes.py` (GitHub and Entra); `test-sources` (logs) | Pass |
| ST-SEC-01 | Canary credentials (OAuth, PAT, Git URL) never leak | `test_provider_routes.py`, `test_sources_git.py`, `test_sources_jobs.py`; `test-sources` (API, logs, `/proc`, tmpfs) | Pass |
| ST-SEC-03 | Disconnect / session end forget the tokens | `test_sessions.py`, `test_provider_routes.py`, `test_providers.py` | Pass |
| ST-PRV-01/02 | Client allowlist (write calls impossible), requested scope | `test_providers.py` | Pass |
| ST-PRV-03 | Real GitHub App and Entra registrations | Manual, needs real accounts | **Not run** (§10.1) |
| P-01 / ST-NET-09 | Host outside the allowlist refused before any window | `test_policy.py`, `test_manager.py`; `test-sources` | Pass |
| H-05 | git through the gateway with `http.proxy` | `test-sources` (public clone) | Pass |
| ST-SQ-01/02/04 | SonarQube permissions (Phase 03 deviation 5, now in the harness) | `test-tools` | Pass |

## 7. Results and coverage

- **ZIP:** a valid archive is analysed end to end and the intake is removed. Traversal, a ratio bomb and a corrupt
  archive are refused on the running stack. An empty archive gives an empty snapshot: no tool applies, so the analysis
  is `FAILED`/`NO_VALID_RESULTS` (ADR-023), never a `COMPLETED` analysis of nothing.
- **Local:** the fixture is listed by alias and analysed. The mount is read-only. An unknown alias and traversal are
  refused.
- **Git URL:** `octocat/Hello-World` is cloned through the acquisition window. The window closes before `SCANNING`
  and `git-history` is FULL. A host outside the allowlist is refused before any window opens.
- **Coverage report:** submodules and LFS pointers are reported as content that was never fetched. The Phase 03
  tool coverage is unchanged (COVERAGE-MATRIX).

## 8. Security evidence

- **Canary credentials (ST-SEC-01):**
  - unit level: a canary in OAuth, PAT and Git URL paths is absent from responses, logs, `repr` and argv;
  - on the running stack: a canary sent to a missing repository fails with `GIT_AUTH_FAILED`, and is absent from the
    API responses, the container logs, the scanner's `/proc` and its tmpfs.
- **OAuth callbacks (ST-WEB-06):** forged, reused, expired and foreign `state` values, and provider errors, end on the
  fixed route. The `code` and `state` values are absent from the nginx and backend logs.
- **Egress:** one host per window, tunnels terminated before the first tool (ST-NET-10), no window and no tunnel
  during any analysis in `test-tools`. Network isolation probes are in `test-sec` (234 PASS).
- **Sandbox:** Landlock ABI 8 on the runners and ABI 7 on the workstation, both ≥ 6. The isolation, secret and
  same-UID probes pass in `test-int`.
- **Fail-closed SonarQube gate:** confirmed on a fresh installation (`test-gate`, 36 PASS).
- **Repository secret scan:** Gitleaks over the full history, with no finding.

## 9. Resource consumption

| Measurement | Where | Value | Target |
|---|---|---|---|
| Stack at rest | runner (`test-sec`) | 1.94 GiB | ≤ 3 GiB |
| Vulnerable repository, five real tools | runner (`test-tools`) | 2,527 MiB stack peak (SonarQube 1,895) | ≤ 6 GiB |
| PT-02b, ~50k LOC | workstation | 3,114 MiB stack peak, no OOM kill | ≤ 6 GiB |
| PT-03, ~1 GiB snapshot | workstation | 3,686 MiB stack peak (scanner 1,816), no OOM kill | ≤ 6 GiB |

The workstation's Docker VM (4.73 GiB) is below the R-27 prerequisite. In the local round, five checks failed on
timing while the host had 0.37 GB of free memory (§10.7). The 16 GB runners did not reproduce them.

## 10. Deviations from the plan

1. **GitHub and Azure DevOps were not validated end to end.** The brief forbids creating App Registrations or
   granting tenant permissions without human authorization and requires synthetic credentials. ST-PRV-03 and
   H-11…H-14 need a real GitHub App, a real Entra registration and an Azure DevOps organization. What is verified:
   the flows against faithful fakes (both providers), the Entra request with the real MSAL library offline, the
   allowlist, the resolution into a git source and the credential path to git (unit level). What is not verified:
   that GitHub accepts the loopback callback (H-13), what the issued Entra token carries (H-12), the bearer clone
   (H-11) and tenant policies (H-14). The fallbacks are implemented (PAT for both).
2. **One non-synthetic fixture.** The brief says "use exclusively synthetic fixtures". Testing the acquisition window
   end to end needs a real Git host: `test-sources` clones GitHub's public sample repository `octocat/Hello-World`
   read-only, without credentials, and sends a random canary credential (never a real token) to a repository name
   that does not exist on `github.com`, which answers `GIT_AUTH_FAILED`. The owner can exclude both with
   `NETWORK=0`; the rest of the source checks are synthetic.
3. **"Limitations are documented in the UI and runbook":** the runbook is done (§9); the UI is Phase 06.
4. **Disconnect does not revoke at the provider** (ADR-033 item 6). Recorded as RR-9, owner decision pending.
5. **`form_post` not used for Entra** (ADR-033 item 4): MSAL's recommendation conflicts with the `SameSite=Lax`
   session binding; the query response mode is used and MSAL's warning is filtered.
6. **Defects found during validation and fixed** (each with a test that failed before the fix):
   - **Product — contract round trip.** `SourceSpec` judged the fields of a kind by the keys sent. The backend
     sends `model_dump_json()` (every field, defaults included), so the worker refused **every** job with 422
     `INVALID_REQUEST` in the rehearsal. The unit tests never serialized the job. Fix: the check is made on values;
     tests: `test_source_spec_survives_the_wire` (scanner) and the backend fake scanner now parses the JSON the
     real worker receives (with the old validator, four backend tests fail).
   - **Product — upload left in the scanner.** When the job was refused, the upload stayed in the scanner's tmpfs
     until its 15-minute expiry and exhausted the two upload slots (the rehearsal's `UPLOAD_SLOTS_EXHAUSTED` and a
     broken stream on the next upload). It also contradicted "immediate wipe on failure". Fix: the backend deletes
     the upload when the analysis ends (idempotent); test `test_upload_is_dropped_in_the_scanner_whatever_the_outcome`
     (refused, unavailable, cancelled, completed).
   - **Product — coverage honesty.** A repository declaring submodules or LFS objects ended `COMPLETED` without
     saying that this content was not fetched. Fix: inventory signals `git-submodules`, `lfs-pointers` and two
     limitation sentences; tests in `test_workspace.py` and `test_findings.py`.
   - **Test — vacuous log checks.** `docker logs --since` read a time without a zone as local time (UTC−3 here), so
     the windows were empty: the callback check failed and the canary-in-logs check passed on 0 bytes. Fix: Unix
     timestamps, and both checks now require the expected lines to be present.
   - **Coverage floor.** TESTING-STRATEGY put the scanner acquisition code at ≥ 90 %, but the Dockerfile enforced
     only `engine/sandbox`. `engine/sources` is now in the 90 % group (measured 95 % with the sandbox).
   - Earlier, at unit level: MSAL's nonce/state mismatch raised `RuntimeError` (would have been a 500, now
     `OAUTH_EXCHANGE_FAILED`); a refused GitHub refresh kept the token (now dropped, 401); test tokens shaped like real
     GitHub tokens made a redaction test trivially true (renamed).
7. **Rehearsal run.** Code and harness changed during it. It is kept as `rehearsal/` and not used for approval.
   **Local consolidated round** (`final/`, code fingerprint `25efb2824ddf5375`) failed 12 checks, from three causes:
   - the empty-ZIP expectation, a test defect;
   - the Edge `DevToolsActivePort` race, a test defect;
   - timing under memory pressure on the shared host: 0.37 GB free, a 3 s Elasticsearch young GC, and a SonarQube
     result fetch beyond the 10 s client timeout. Six `test-tools` checks follow from that one failure.

   That fetch failure was silent, which is a product defect and is now fixed. The rest is an environment cause, as a
   hypothesis consistent with the 16 GB runners passing the same checks. The round is not used for approval.
8. **Project CI (ADR-034)** was added during this phase at the owner's request. The heavy workflow was registered on
   `main` by a single commit holding only the workflow and its script (`c9a09a3`), authorized by the owner. No phase
   code was merged.

## 11. Residual risks

| ID | Risk | Status |
|---|---|---|
| RR-9 (new) | A forgotten provider token stays valid at the provider until it expires | Proposed: accept (THREAT-MODEL §6); owner decision pending |
| RR-1 | Exfiltration during the acquisition window | Unchanged; the window now carries real clones: one host, ≤ 600 s, tunnels terminated before `SCANNING` (verified, §8) |
| RR-4 | Memory not scrubbed | Now also covers provider tokens and PATs; dereferenced and removed from the redaction registry on disconnect/expiry |
| RR-5 | Single-user trust model | The session cookie binds tokens to one browser profile; anyone using that profile holds them |
| H-11…H-14 | Provider behaviour with real registrations | Open (§10.1); fallbacks implemented |
| Session cookie without `Secure` | Plain http on loopback | By design (ADR-015, SSH tunnel remotely) |
| git parser | A malicious server or repository exploiting git | Confined process, no route out except the window, pinned Debian package, patched with Debian security releases |

## 12. Pending hypotheses

| ID | Status |
|---|---|
| H-05 | Confirmed (§6.3) |
| H-32 | Confirmed: GitHub runners offer Landlock ABI 8, cgroup v2 and 15.6 GiB (ADR-034) |
| H-11, H-12, H-13, H-14 | Not tested: need real registrations (owner action, RUNBOOK §9.5–9.6) |
| H-18 | Confirmed for a small fixture on Docker Desktop; performance on large trees: Phase 08 |
| H-16b, H-31 | Unchanged from Phase 03 |

Outcomes are recorded in IMPLEMENTATION-PLAN ("Phase 04 outcomes").

## 13. Acceptance criteria (IMPLEMENTATION-PLAN, Phase 04)

| Criterion | Status |
|---|---|
| All five sources complete an analysis end to end | **Partly.** ZIP, local and Git URL: met on the running stack. GitHub and Azure DevOps: met against fakes only; real registrations pending (§10.1) |
| Canary credentials never leak | Met (ST-SEC-01, unit and stack) |
| Malicious-input corpora are 100 % rejected | Met for the ZIP, path, link, injection and execution corpora (§6.3) |
| Least-privilege registrations work. Fallbacks work | Fallbacks (PAT) work against fakes. Registrations not tested (owner action) |
| Limitations are documented in the UI and runbook | Runbook: met (§9). UI: Phase 06 |

## 14. GO / NO-GO

**Technical GO for human review**, with three conditions the owner must decide:
1. RR-9 and ADR-033.
2. The real GitHub App and Entra registrations (ST-PRV-03, H-11…H-14).
3. The "Ready" confirmation on the branch head, recorded in PR #1.

Phase 05 has not started and needs explicit approval.
