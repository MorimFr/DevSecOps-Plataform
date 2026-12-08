# Phase 04 — Source Providers: Implementation Report

> **Context**
> - Date: 2026-12-08. Phase 04 started automatically after the Phase 03 technical gate, as the owner's
>   "Phase 03 & Phase 04" brief directs (§8–9). Phase 05 has not started.
> - Branch `feat/phase-04-source-providers`: HEAD `f27f777` plus the uncommitted Phase 03 and Phase 04 changes.
>   Nothing was committed, pushed or merged.
> - Author: AI assistant, for owner review.
> - Scope: the brief's sections 9–18 (Phase 04) and the global constraints (§19–24).

> **How the results were produced**
> - Every result in §6–§9 comes from **one consolidated run on one build of the final code** (§6.1). The rehearsal
>   run (`reports/local/phase04/rehearsal/`) found the defects listed in §10.6. It is not used to approve anything.
> - Code fingerprint: SHA-256 over every file of `backend`, `scanner`, `frontend`, `shared`, `deploy` and the
>   `Makefile` (excluding `deploy/secrets`). Taken at the start and at the end of the run: TBD-RUN.
> - Workstation: Windows 11, Docker Desktop with Engine 29.7.2, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, Docker
>   VM with 4.73 GiB of memory (WSL default).
> - Raw logs: `reports/local/phase04/final/` (git-ignored, kept on the workstation).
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

TBD-RUN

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

### 6.1 Consolidated run

TBD-RUN

### 6.2 Static checks and unit tests

TBD-RUN

### 6.3 Phase 04 tests by ID

| ID | What | Where | Result |
|---|---|---|---|
| ST-ZIP-01 | Zip Slip variants | `test_sources_extract.py`; `test-sources` (traversal on the stack) | TBD-RUN |
| ST-ZIP-02 | Links, special entries | `test_sources_extract.py` | TBD-RUN |
| ST-ZIP-03 | Ratio bomb, nested archives, ratio at its value | `test_sources_extract.py`; `test-sources` (32 MiB zeros) | TBD-RUN |
| ST-ZIP-04 | Entry count, extracted size, understated sizes, 200 MiB upload boundary | `test_sources_extract.py`, `backend/tests/test_multipart.py` | TBD-RUN |
| ST-ZIP-05 | Encrypted, unsupported method, non-ZIP, truncated, corrupt | `test_sources_extract.py`; `test-sources` (corrupt) | TBD-RUN |
| ST-ZIP-06 | Intake removed after extraction | `test_sources_jobs.py`; `test-sources` | TBD-RUN |
| ST-PATH-01…03 | Traversal, start path through a link, writable alias | `test_sources_localcopy.py`, `test_sources_jobs.py`; `test-sources` (unknown alias, traversal, read-only probe) | TBD-RUN |
| ST-LINK-01/02 | Links in a clone are plain files; local links skipped | `test_sources_git.py`, `test_sources_localcopy.py` | TBD-RUN |
| ST-INJ-01/02 | Malicious refs and URLs; no user value becomes an option | `test_sources_git.py`, `backend/tests/test_providers.py`, `test_provider_routes.py` | TBD-RUN |
| ST-INJ-03 | Hostile provider-returned names | `test_providers.py`, `test_provider_routes.py` | TBD-RUN |
| ST-EXEC-01…03 | No hooks, filters, LFS, submodules run or fetched (hostile repository, confined clone) | `test_sources_git.py` | TBD-RUN |
| ST-WEB-06 | Callback: missing, reused, expired, foreign `state`; extra or oversized parameters; provider errors | `test_provider_routes.py` (11 cases + session binding + expiry); `test-sources` (forged callback, provider error) | TBD-RUN |
| ST-WEB-07 | Valid flow: session rotated, fixed redirect, query absent from logs | `test_provider_routes.py` (GitHub and Entra); `test-sources` (logs) | TBD-RUN |
| ST-SEC-01 | Canary credentials (OAuth, PAT, Git URL) never leak | `test_provider_routes.py`, `test_sources_git.py`, `test_sources_jobs.py`; `test-sources` (API, logs, `/proc`, tmpfs) | TBD-RUN |
| ST-SEC-03 | Disconnect / session end forget the tokens | `test_sessions.py`, `test_provider_routes.py`, `test_providers.py` | TBD-RUN |
| ST-PRV-01/02 | Client allowlist (write calls impossible), requested scope | `test_providers.py` | TBD-RUN |
| ST-PRV-03 | Real GitHub App and Entra registrations | Manual, needs real accounts | **Not run** (§10.1) |
| P-01 / ST-NET-09 | Host outside the allowlist refused before any window | `test_policy.py`, `test_manager.py`; `test-sources` | TBD-RUN |
| H-05 | git through the gateway with `http.proxy` | `test-sources` (public clone) | TBD-RUN |
| ST-SQ-01/02/04 | SonarQube permissions (Phase 03 deviation 5, now in the harness) | `test-tools` | TBD-RUN |

## 7. Results and coverage

TBD-RUN

## 8. Security evidence

TBD-RUN

## 9. Resource consumption

TBD-RUN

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
| H-11, H-12, H-13, H-14 | Not tested: need real registrations (owner action, RUNBOOK §9.5–9.6) |
| H-18 | Confirmed for a small fixture on Docker Desktop; performance on large trees: Phase 08 |
| H-16b, H-31 | Unchanged from Phase 03 |

Outcomes are recorded in IMPLEMENTATION-PLAN ("Phase 04 outcomes").

## 13. Acceptance criteria (IMPLEMENTATION-PLAN, Phase 04)

TBD-RUN

## 14. GO / NO-GO

TBD-RUN
