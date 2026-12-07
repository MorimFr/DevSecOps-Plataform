# Phase 02 — Scan Engine: Implementation Report

> **Context**
> - Date: 2026-12-07.
> - Branch: `feat/phase-02-scan-engine`. Nothing is committed, as instructed.
> - Author: AI assistant, for owner review.
> - Scope: the Phase 01 corrections 1.1–1.5 and IMPLEMENTATION-PLAN "Phase 02". Nothing from Phase 03 was started:
>   no real scanner, no acquisition (git, ZIP extraction, local directories), no provider, no UI work.
>
> **How the results were produced**
> - Every result below comes from a command run on the development workstation: Windows 11, Docker Desktop with
>   Engine 29.7.2 on WSL2.
> - The raw logs are in `reports/local/phase02/`, which is git-ignored and stays on the workstation.
> - Only synthetic data and fake adapters were used. No real credentials and no real repositories.
>
> **Shared host**
> - The `azure-cloudops` containers hold port 3000, so the main stack was tested on `DSP_PUBLIC_PORT=3100`, and the
>   gate test used a disposable project on port 3101.
> - No foreign container was stopped or changed by this work.

## 1. Executive summary

**Phase 01 corrections.** All five are implemented and tested.

| # | Correction | Mechanism | Tests |
|---|---|---|---|
| 1.1 | Fail-closed SonarQube startup | The backend owns the SonarQube bootstrap. nginx serves `/sonarqube/` only through an `auth_request` to the backend's gate. | Six scenarios on a fresh installation, with a sampled invariant: zero violations in every sample. |
| 1.2 | Worker secret isolation | The scanner now holds only the secret's SHA-256 verifier, and the worker API also checks the caller's network identity. | Probed from `docker exec` and from inside an analysis subprocess: the secret is found nowhere. |
| 1.3 | Backend API isolation (F-03/T-25, ST-NET-11) | Network identity (ADR-027), never headers. nginx no longer listens on the internal networks. | All forged-header requests from the scanner and SonarQube are refused. |
| 1.4 | SonarQube trust boundary | The proxy to SonarQube is read-only and credential-free, with a path-scoped CSP and a COOP split. The native UI stays available anonymously. | Proxy behaviour verified at HTTP level. The strong fix, a separate origin, is **proposed** as ADR-028: it changes the approved architecture (see §11). |
| 1.5 | `DSP_PUBLIC_PORT` | Default `127.0.0.1:3000`, override consistent across Compose, nginx (Host allowlist and CSP), the backend (origins) and the OAuth redirect URIs. | Port 3101 (gate project) and 3100 (main stack). |

**Phase 02 scope.** All of it is implemented with the FakeAdapter:
- worker API and shared contracts with JSON Schemas;
- Workspace Manager on tmpfs;
- ScannerAdapter, Registry, Executor and SequentialExecutor;
- the secure subprocess runner;
- the backend state machine with ADR-023 classification;
- per-tool progress over SSE;
- cancel, timeouts and failure isolation;
- 60-minute retention, Discard, startup reconciliation, and memory and result limits;
- the streaming upload path;
- the egress gateway per ADR-021.

**Verification results.**

| Check | Result |
|---|---|
| `make check` (static checks, unit tests, coverage floors) | Green on the final code. |
| Unit tests | 254 in the backend, 160 in the scanner. |
| Coverage | `egress` 96 %, `analyses` 93 %, `sandbox` 97 %. Backend total 90 %, scanner total 95 %. |
| `harden-check` | PASS. |
| `net-check` | 90 assertions PASS, plus 1 known WARN (H-26). |
| `swap-check` | PASS. |
| `gate_check.sh` | All scenarios PASS. |
| Engine integration (`engine_check.py`) | 81/81 PASS on the build before the last backend fix. Later runs: see §7.3. |

The resource targets are respected:

| Measure | Target | Measured |
|---|---|---|
| Memory at rest | ≤ 3 GiB | 1.69–1.72 GiB |
| Memory peak during the synthetic analyses, which include a deliberate memory-hog tool | ≤ 6 GiB | 3.06 GiB |

**Found and fixed during validation.**
- Product bugs: the uvicorn access log was re-enabled by our logging setup, and scanner notes were duplicated in the
  analysis timeline.
- Test and script defects: a `pipefail` race that could turn a secret hit into a PASS in `net-check`, and
  timing-sensitive tests.

**Open items.**

1. **ADR-027** (network identity) is implemented and needs owner approval.
2. **ADR-028** (separate SonarQube origin) needs a decision before Phase 03 analyses untrusted repositories.
3. **`coverage` 7.18.0** was added as a dev-only dependency and needs approval.
4. **H-27** needs a manual browser check.
5. **Consolidated integration run.** The last run was interrupted by an external stop of every container on the
   host (§7.3). One clean `make up-test && make test-int` run (about 3 min) is still needed.

**Recommendation:** conditional GO for Phase 03 (§13).

## 2. Phase 01 corrections (final)

### 2.1 Secure startup (1.1)

**Design.**
- The backend's `SonarGate` polls `api/system/status` every 5 s and runs the bootstrap in three cases:
  - the first time SonarQube is UP;
  - when the instance id changes, or SonarQube returns after being unavailable;
  - every 300 s, to re-verify.

  The bootstrap replaces the default admin password, applies the instance settings and verifies that anonymous users
  are read-only.
- The gate is open only while the last verification passed and the last good poll is less than 15 s old.
- After a failed verification, the backend retries after 5, 10, 30 and 60 s.
- When the gate first opens, a sweep removes leftover `dsp-*` projects and tokens.
- nginx calls `auth_request /_dsp/sonar-gate` → `backend:8000/internal/sonar-gate`, which returns 204 (open) or 403
  (closed). Any non-204 answer, and a backend that is down, maps to a `503` page.
- `up.sh` no longer orders the services to protect the bootstrap. It starts everything, then waits for the gate.

**Validation.** `deploy/tests/gate_check.sh` runs on a separate Compose project, `dspgate`, with its own empty volumes
on port 3101. At the end it deletes only that project's containers, networks and volumes.

About once per second, the script samples two things:
- the published `/sonarqube/api/system/status` code;
- whether SonarQube itself accepts `admin:admin`, checked from inside the SonarQube container.

**Invariant:** never a published 200 while `admin:admin` is valid.

| Scenario | Observed (published code / default admin valid) | Result |
|---|---|---|
| S1 Plain `docker compose up -d` on empty volumes (no make, no wait) | 71× 503/down, **22× 503/true**, 5× 503/false, then 200/false after 511 s | PASS. The default password was live inside SonarQube for about 22 samples while the published port answered 503. |
| S1b Port override 3101 | `public_origin`, OAuth URIs, CSP and the published binding all on 3101. `Host: 127.0.0.1:3000` → 400. | PASS |
| S2 SonarQube container restart | Closed within 4 s, reopened after re-verification (272 s) | PASS |
| S3 Backend restart (gate state is in memory) | Closed (backend down → 503), reopened 30 s later | PASS |
| S4 Configuration failure: admin password drifted inside SonarQube, then SonarQube restarted | 42× 503/down, **26× 503/false while verification failed**. Backend logged the failure without the password. After the password was restored, the gate reopened in 38 s (backoff). | PASS |
| S5 Docker restart, simulated by killing and starting every container of the project | Closed (000/503), reopened after verification (139 s) | PASS |
| S6 Interrupted bootstrap: fresh volumes, backend killed the moment SonarQube first reported UP, while `admin:admin` was valid | 503 with the backend down. 3× 503/true, 2× 503/false, then 200/false after the restarted backend completed the bootstrap. | PASS |
| Invariant across every sample | 0 violations | **PASS** |

A real Docker Desktop restart was **not** performed: it would have stopped the other project's containers. S5 is the
closest simulation allowed.

### 2.2 Worker secret isolation (1.2)

**Delivery change.**
- Phase 01 delivered the worker secret through `scanner.env` (the environment). Phase 02 replaces this.
- `make bootstrap` derives `worker_secret_sha256`, and only that file is mounted in the scanner.
- The obsolete `scanner.env` is deleted only when it holds exactly the current secret. It was deleted on this
  workstation.

**Worker API checks (ADR-027).** Every request needs both:
- the backend's network identity;
- `Bearer <secret>`, compared in constant time with the verifier.

**Unchanged protections.** The worker stays non-dumpable and a child subreaper. Tools get an allowlisted environment.

**Evidence.**

| Probe | Where | Result |
|---|---|---|
| `/run/secrets` contents | inside a tool process (`secret-probe`), and `docker exec` | `worker_secret_sha256` only |
| `/proc/1/environ`, `/proc/1/mem` of the worker | tool process, and same-UID `docker exec` | denied |
| Secret in any readable `/proc/*/environ` | tool process | 0 hits (0 readable) |
| `SECRET`/`TOKEN`/`PASSWORD` keys in the tool environment | tool process | 0 |
| Secret in `docker inspect` (scanner, backend), exec environment, `/run /tmp /workspaces /opt/dsp /etc`, worker cmdline | host | absent |
| Worker API from the tool: loopback, the service name, and with the verifier as bearer | tool process | 403 / 403 / 403 |
| Worker API from SonarQube **with the real secret** | `docker exec` | 403 (wrong peer) |
| Backend: no secret / wrong / right | `docker exec` | 401 / 401 / 200 |

Healthchecks don't need the secret: `/livez` is loopback only. Auxiliary processes (`engine.healthcheck`,
`egress_probe`, tools) never receive it.

### 2.3 Backend API isolation (1.3, F-03/T-25, ST-NET-11)

**Mechanism (ADR-027).**
- `PeerGuardMiddleware` admits `/api/*` and `/internal/sonar-gate` only from the frontend's address, as resolved
  through Docker DNS.
- `/livez` is admitted only from loopback. Everything else gets 404.
- No header takes part in this decision.
- nginx now listens only on its `public` network address. Without this, SonarQube could have used nginx on `sonar-ui`
  as a relay and inherited the frontend's identity.

**ST-NET-11 evidence.**
- From the scanner and from SonarQube, with forged `Host`, `Origin`, `Sec-Fetch-Site: same-origin`,
  `X-DSP-Request: 1` and `X-Forwarded-For`:
  - `GET /api/health`, `/api/status`, `/api/analyses`, `/api/config` → **403**;
  - `POST /api/analyses`, `/api/uploads` → **403**;
  - `GET /internal/sonar-gate` → **403**.
- `sonarqube → frontend:8080` (over `sonar-ui`) and `backend → frontend:8080` (over `edge`): connection refused.

### 2.4 SonarQube trust boundary (1.4)

| Aspect | Finding | Control implemented |
|---|---|---|
| Cookies | Same origin, so the future platform session cookie would be sent to SonarQube and readable by SonarQube scripts if not `HttpOnly` | `Cookie` and `Authorization` stripped toward SonarQube, `Set-Cookie` hidden. Phase 04 cookie must be `HttpOnly` (SECURITY §4). |
| Same-origin requests | A script in a SonarQube page can `fetch('/api/…')` with the right `Origin` and `X-DSP-Request`, which passes ADR-024 | Extra CSP on `/sonarqube/`: `connect-src` and `form-action` limited to `http://127.0.0.1:<port>/sonarqube/` and `http://localhost:<port>/sonarqube/`, plus `frame-ancestors 'none'` and `object-src 'none'` |
| Window handles | `window.open` of the SPA from SonarQube | SPA `COOP: same-origin`, SonarQube `COOP: same-origin-allow-popups`, so the SPA is isolated in its own browsing context group (H-27) |
| Framing | — | SPA and API: `frame-ancestors 'none'`, `X-Frame-Options: DENY`. API: `CORP same-origin`, `sandbox` CSP. |
| Admin endpoints | Login and admin UI reachable through the proxy | GET/HEAD only (POST → 405). `sessions`, `oauth2`, `account`, `admin`, `api/authentication`, `api/user_tokens`, `api/users`, `api/permissions` → 404. The admin password sent through the proxy is refused (header stripped). |
| Native UI | Preserved: anonymous read-only browsing (ADR-008). No administrative login added to the platform. | 31/31 page assets load. `api/system/status` reachable. |

**Residual risk (T-27).** CSP path matching is ignored after a redirect, and the protection depends on browser CSP
and COOP behaviour. Full isolation needs a separate origin. That changes ADR-012, so it is **proposed, not
implemented**: ADR-028, options A/B/C, recommendation C (`sonar.localhost`), with fallback B (second loopback port).
This is the stop-and-ask case of the instructions.

### 2.5 Port configuration (1.5)

`DSP_PUBLIC_PORT` (default 3000; digits only, 1–65535) drives:
- the Compose publish (`127.0.0.1:<port>:8080`);
- the nginx Host allowlist and the SonarQube CSP, both rendered by the entrypoint;
- the backend's allowed hosts and origins, and `public_origin`;
- the OAuth redirect URIs `http://127.0.0.1:<port>/api/providers/{github,azure-devops}/callback`, exposed by
  `/api/config` for Phase 04.

Verified on 3101 (S1b) and 3100: the CSP, `/api/config` and the published binding all follow the port, and a
foreign-port Host gets 400.

## 3. Phase 02 implementation

| Area | Implementation |
|---|---|
| Contracts | `shared/dsp_common/contracts.py` (Pydantic v2, contract v1), `netid.py`. Ten JSON Schemas generated in `shared/schemas/`, with a drift test. |
| Worker API | Pure-ASGI guard: peer, bearer and body limits. Jobs: create, scan, status, cancel, results, purge, purge-all. Uploads: PUT, DELETE. Adapters, health. Startup sweep, maintenance loop (reaping, upload expiry), purge-all at shutdown. |
| Workspace Manager | Per-job tmpfs tree, path validation, capacity accounting (quota 1 GiB), wipe-before-terminal, startup wipe. |
| Adapters | `ScannerAdapter` protocol, `AdapterRegistry`, `FakeAdapter`. Fake adapters are registered only in test mode. Scenarios: succeed, findings, limited, fail, invalid-output, timeout, slow, not-applicable, orphan, output-flood, memory-hog, egress-attempt, secret-probe. |
| Executor | `Executor` interface and `SequentialExecutor`: per-tool status, findings cap, deadlines, cancel. |
| Subprocess runner | argv-only (`shell=False`), new session and process group, rlimits (AS, FSIZE, NOFILE, NPROC, CORE=0), timeouts with SIGTERM→SIGKILL of the group, orphan reaping (subreaper), scrubbed env, `cwd` outside the source, output caps. |
| Backend state machine | QUEUED → ACQUIRING → SCANNING → FINALIZING → COMPLETED/PARTIAL/FAILED/CANCELLED. Single active analysis. Polling of the scanner; instance change → `SCANNER_RESTARTED`. |
| Classification | `classification.py` (ADR-023), with the limitation notice on every result. |
| SSE | `/api/analyses/{id}/events`: snapshot first, events on change, 15 s keep-alive, at most 8 subscribers, `removed` event on purge. |
| Cancel, timeouts, isolation | Cancel in every phase. The tool's process group is killed, and its workspace is wiped before `CANCELLED` is published. A tool failure marks only that tool. |
| Retention | `terminal + 3600 s`, Discard (409 while active), purge order: SonarQube cleanup → scanner purge (retried) → drop. Startup reconciliation: `purge-all` with backoff before `ready`. |
| Upload path | Streaming multipart parser: one `file` part, exact 200 MiB cap. Chunked PUT to the scanner tmpfs, where the cap is applied again. Single-use `upload_id` (TTL 900 s). Phase 02 acquisition of an upload fails with `EXTRACTOR_NOT_AVAILABLE`. |
| Limits | API rate limits (analyses 10/min, uploads 10/min, actions 60/min). Body limits: nginx 1 MiB, uploads 201 MiB; worker per-route limits. Findings and result caps. Retained jobs in the scanner ≤ 8. |
| Egress gateway (ADR-021) | `asyncio` and standard library only, see §4.3. |

## 4. Architecture as implemented

### 4.1 Containers and networks

The topology is unchanged: five containers and six networks (ADR-025 `public` approved). Changes:

| Change | Detail |
|---|---|
| Backend `:3128` | The egress gateway, beside the API on `:8000`. One process, one Uvicorn worker. |
| nginx listener | Bound to the `public` address only. The entrypoint takes it from the single default route and fails closed if it is ambiguous. |
| Scanner secrets | `worker_secret_sha256` only. No `env_file`. |
| Test overlay | `deploy/compose.test.yaml` (`DSP_TEST_MODE=1`, retention 20 s, re-verification 30 s). Bounded in code, rejected outside test mode. |

### 4.2 Internal authorization (ADR-027)

| Listener | Accepts |
|---|---|
| backend `/api/*`, `/internal/sonar-gate` | frontend address |
| backend `/livez` | loopback |
| backend `:3128` | scanner address, inside a window, `Basic dsp:<window token>` |
| scanner `:8080` (all but `/livez`) | backend address and bearer (verifier) |
| nginx `:8080` | connections to the `public` address only |

### 4.3 Analysis and egress flow

1. `POST /api/analyses`. The backend validates the request in this order:
   1. readiness;
   2. the single slot;
   3. that test features are used only in test mode;
   4. that the egress host is in the allowlist;
   5. the tool selections;
   6. the upload.
2. If the request includes an egress probe (test mode, in place of git), the backend opens an acquisition window. The
   window allows exactly one host on port 443, must be in `DSP_EGRESS_GIT_HOSTS`, lasts ≤ 600 s and has its own token.
3. The backend calls `POST /jobs`; the scanner acquires (Phase 02: synthetic files, or the CONNECT probe) and reaches
   `ACQUIRED`.
4. The backend calls `close_window()`. Every tunnel is aborted and its task awaited. `SCANNING` starts only when
   `window is None` and `open_tunnels == 0`. The `state_blocks_egress` callback refuses any CONNECT during SCANNING
   and FINALIZING.
5. `POST /jobs/{id}/scan`. The sequential executor runs; the backend polls status (1 s) and publishes SSE.
6. Results → classification → retention. The scanner copy is purged as soon as the results are in.

**Gateway rules.**
- CONNECT only (other methods 405). The caller must be the scanner (403) and a window must be open (403); the window
  token is required (407).
- Port 443 only. Host names must be LDH names whose last label starts with a letter, so IP literals are refused.
- DNS is resolved by the gateway. Every answer must be public (loopback, RFC 1918, link-local and metadata, CGNAT,
  ULA, mapped/6to4/Teredo/NAT64 forms are refused), and the gateway connects to the address it validated.
- Limits:
  - 64 MiB up and 1 GiB + 64 MiB down per tunnel;
  - 8 tunnels per window, 16 connections in total;
  - a 200-entry decision log holding the host, port, decision and byte counts only;
  - closure records.

## 5. Files changed

**Shared (new)**
- `shared/dsp_common/{contracts,netid,export_schemas}.py`
- `shared/schemas/*.schema.json`

**Scanner**
- New:
  - `engine/{config,jobs,uploads,workspace,inventory,egress_probe}.py`
  - `engine/adapters/`, `engine/executor/`, `engine/sandbox/`
  - tests: `conftest`, `test_{api,contracts,executor,jobs,netid,process_security,runner,uploads,workspace}.py`
- Modified: `engine/__main__.py`, `engine/process_security.py`, `engine/worker_api/app.py`, `Dockerfile` (root
  context, coverage floors), `pyproject.toml`, `requirements-dev.lock`.
- Replaced:
  - `scanner/.dockerignore` → `scanner/Dockerfile.dockerignore`
  - `tests/test_worker.py` → `test_api.py`

**Backend**
- New:
  - `app/analyses/`, `app/api/`, `app/egress/`, `app/internal/`
  - `app/core/{asgi,clock,peers,ratelimit}.py`
  - `app/sonar/{admin,gate}.py`
  - tests: `conftest`, `test_{api,classification,config,gate,gateway,http_client,manager,multipart,peers,policy}.py`
- Modified:
  - `app/core/{config,guards,logging}.py`
  - `app/{main,healthcheck}.py`
  - `app/sonar/bootstrap.py`
  - `tests/{test_guards,test_logging}.py`
  - `Dockerfile`, `pyproject.toml`, `requirements-dev.lock`
- Replaced: `backend/.dockerignore` → `backend/Dockerfile.dockerignore`.

**Deploy**
- `compose.yaml`; new `compose.test.yaml`.
- nginx: `nginx.conf`, `entrypoint.sh`, new `snippets/proxy-backend.conf`.
- Scripts: `bootstrap`, `check`, `harden-check`, `lib`, `net-check`, `reset`, `up`.
- New tests: `deploy/tests/{engine_check.py,gate_check.sh}`.
- `secrets/README.md`.

**Docs and root**
- Docs: `ARCHITECTURE`, `DECISIONS` (ADR-025/026 approved, ADR-027, ADR-028), `IMPLEMENTATION-PLAN` (H-23
  superseded, H-27…H-29), `RUNBOOK`, `SECURITY`, `TESTING-STRATEGY` (ST-NET-12, ST-SQ-06/07, ST-SEC-05, commands),
  `THREAT-MODEL` (T-25 closed, T-27…T-29, new data flows), this report.
- Root: `README.md`, `CLAUDE.md` (current phase), `VERSIONS.md` (`coverage`), `Makefile` (`up-test`, `test-int`,
  `test-gate`).

**Code size**
- Backend: 2,903 lines of application code, 2,432 lines of tests.
- Scanner: 2,446 lines of application code, 1,632 lines of tests.
- Shared: 462 lines.

## 6. Contracts and endpoints

### 6.1 Browser API

Reached through nginx and served to the frontend peer only. The ADR-024 guards apply.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/health`, `/api/config`, `/api/status`, `/api/scanners` | `config`: public origin, OAuth redirect URIs, retention, test mode |
| POST | `/api/analyses` | 202 `AnalysisView`. 409 `ANALYSIS_ACTIVE`, 400 validation codes, 429. |
| GET | `/api/analyses`, `/api/analyses/{id}`, `/api/analyses/{id}/results` | Results always carry the limitation notice |
| GET | `/api/analyses/{id}/events` | SSE |
| POST | `/api/analyses/{id}/cancel`, `/api/analyses/{id}/discard` | discard 204; 409 while active |
| POST | `/api/uploads` | multipart, 201 `UploadAccepted` |
| GET | `/api/test/egress` | test mode only: gateway snapshot |
| GET | `/internal/sonar-gate` | nginx `auth_request` only: 204/403 |
| GET | `/livez` | loopback only |

### 6.2 Worker API

Served to the backend peer only, with the bearer secret.

| Method | Path |
|---|---|
| GET | `/health`, `/adapters`, `/jobs/{id}`, `/jobs/{id}/results` |
| POST | `/jobs` (202), `/jobs/{id}/scan` (202), `/jobs/{id}/cancel`, `/jobs/{id}/purge` (204), `/purge-all` |
| PUT, DELETE | `/uploads/{id}` (201, 204) |
| GET | `/livez`, loopback only |

### 6.3 Schemas and states

The schemas in `shared/schemas/` cover `JobRequest`, `JobStatus`, `JobResults`, `AdapterInfo`, `WorkerHealth`,
`Finding`, `CreateAnalysisRequest`, `AnalysisView`, `AnalysisResults` and `UploadAccepted`.

The analysis states are the canonical ones of ARCHITECTURE §5.1, and so are the tool statuses, including
`NOT_SELECTED` and `NOT_APPLICABLE`. Findings never affect classification.

## 7. Test results

### 7.1 Static checks and unit tests (`make check`, final code)

All ten steps PASS:
- Compose config: base and test overlay;
- Hadolint: three Dockerfiles;
- ShellCheck: scripts, test scripts, entrypoint;
- backend test stage: Ruff, `mypy --strict`, pytest, coverage floors;
- scanner test stage: the same;
- frontend: tsc and Vite;
- `nginx -t` with the generated includes;
- secrets untracked.

| Suite | Tests | Result |
|---|---|---|
| Backend | 254 | all pass |
| Scanner | 160 | all pass |

The scanner tests run in a real sandbox (real subprocesses, rlimits, process groups, a subreaper).

### 7.2 Security checks against the running stack (`DSP_PUBLIC_PORT=3100`, test overlay)

| Check | Result |
|---|---|
| `harden-check` (ST-HARD-01/02, incl. `:3128` not published) | PASS |
| `net-check` | **90 PASS**, 1 WARN (frontend egress on Docker Desktop, H-26, known) |
| `swap-check` (ST-DATA-03) | PASS: swap.max 0, never swapped, OOM at the limit; the control did swap |
| `gate_check.sh` (ST-SQ-06) | PASS, §2.1 |

`net-check` covers:
- ST-NET-01/06/07/08/11/12;
- ST-SQ-05/07;
- ST-SEC-05 (container probes);
- the communication matrix;
- H-01;
- ST-WEB-01/08 (partial), including the 1 MiB body limit (413).

### 7.3 Engine integration (`deploy/tests/engine_check.py`, synthetic only)

Run #2 used the build with the timeline fix and before the logging fix. **81/81 PASS in 2 min 39 s.**

| Group | Evidence |
|---|---|
| Outcomes | COMPLETED; NOT_APPLICABLE + NOT_SELECTED → COMPLETED; PARTIAL (fail); PARTIAL (LIMITED + REDUCED coverage); FAILED (fail + invalid output); PARTIAL (TIMED_OUT); findings exit 1 → SUCCEEDED |
| Isolation | Output flood and memory hog → those tools FAILED, the other tool SUCCEEDED. Scanner healthy, 0 restarts. |
| Orphans | A detached grandchild (setsid) is killed with the group; no stray process remains |
| Concurrency, Discard | Second analysis → 409 `ANALYSIS_ACTIVE`. Discard while active → 409. |
| SSE, Cancel | SSE progress, then a terminal `CANCELLED` event. CANCELLED about 1 s after the request; tool processes gone; the next analysis is accepted at once. |
| Secret probe | §2.2 |
| Egress (ST-NET-02) | During SCANNING: direct TCP refused, no DNS, CONNECT 403 |
| Egress (ST-NET-09) | `example.com` → 400 `EGRESS_HOST_NOT_ALLOWED`; no window opened |
| Egress (ST-NET-06) | CONNECT `github.com:443` allowed in the window, TLS 1.3 handshake. Window closed and 0 tunnels after acquisition. |
| Egress (ST-NET-10) | Lingering tunnel cut by `close_window` (`terminated=1`) at 1796657822.097; first tool started at 1796657822.117. Timeline: `window closed …; tunnels terminated=1; open=0` → `SCANNING`. |
| Upload | 201. The analysis fails closed (`EXTRACTOR_NOT_AVAILABLE`), the `upload_id` is single use, non-multipart → 415. |
| Discard, retention | Discard → 204, then 404 for the view and results. 20 s retention countdown → 404 after expiry. |
| Crash recovery | Scanner restart mid-analysis → FAILED (`SCANNER_RESTARTED`/`SCANNER_UNAVAILABLE`), ready again. Backend restart → ready after reconciliation, analysis gone (404), no scanner process, `/workspaces` empty, a new analysis completes. |

**Runs after run #2.** Each failure was investigated, and none was a product defect.

| Run | Result | Cause | Fix |
|---|---|---|---|
| #3 (final backend image) | 78 PASS, 2 FAIL | The cancel test waited for SSE events while the two slow tools finished, so the cancel arrived after completion. Test design. | Three slow tools, a shorter wait, and a precondition check that the analysis is still active. |
| #4 | 80 PASS, 1 FAIL | The process probe listed Docker's own `python -m engine.healthcheck` exec. False positive. | Exactly that process is excluded. |
| #5 | Interrupted | At 16:03:42 UTC every container on the host was stopped at the same instant, both `dsp` and `azure-cloudops`, each with its own stop signal: an external "stop all" (Docker events). Not caused by this work. | Containers not restarted, to respect that action. |

Across runs #3 and #4, every check passed on the final backend image. **A single consolidated green run with the
final test script is still to be done** (`make up-test && make test-int`, about 3 min).

### 7.4 Coverage of the integration tests

| Test | Covered by |
|---|---|
| ST-NET-04/05/08 in-window cases: SSRF matrix, DNS rebinding with a flipping resolver, allowlisted host that is not the window target | Gateway unit tests against the real listener (`test_gateway.py`, `test_policy.py`) |
| ST-DATA-04 (capacity overflow) | Unit level |
| ST-ZIP-04 (upload cap) | Unit level, exact cap in the backend and the scanner. A 200 MiB upload through nginx was not run. |

The ST-NET-04/05/08 in-window cases cannot be driven at integration level: only the scanner holds a window token, for
about 1 s.

## 8. Coverage

Final runs; the floors come from TESTING-STRATEGY §3 and are enforced in the Dockerfile test stages.

| Package group | Floor | Measured |
|---|---|---|
| `backend/app/egress` | 90 % | **96 %** |
| `backend/app/analyses` | 90 % | **93 %** (egress + analyses together: 95 %) |
| `scanner/engine/sandbox` | 90 % | **97 %** |
| Backend total | 80 % | **90 %** |
| Scanner total | 80 % | **95 %** |

Excluded from measurement:
- backend: nothing;
- scanner: `fake_tool.py`, `egress_probe.py`, `__main__.py`, `healthcheck.py`. They run as separate processes and
  are exercised by the integration tests.

Lowest modules:
- backend `main.py` 51 % (process wiring, exercised by the integration tests);
- `sonar/bootstrap.py` 69 % (exercised by `gate_check.sh` against a real SonarQube).

## 9. Security evidence (summary)

| Requirement | Status | Evidence |
|---|---|---|
| Default SonarQube password never reachable through the published interface | Verified in 6 scenarios, 0 invariant violations | `gate_check.log` |
| Worker secret not obtainable by an analysis subprocess | Verified (probe from inside a tool) | `engine_check`, `net_check.log` |
| Scanner and SonarQube cannot use the browser API, even with forged headers | Verified (ST-NET-11) | `net_check.log` |
| Not only client-controlled headers | Identity is the TCP peer, so headers are irrelevant. Sound if H-28 holds (supported, not proven). | ADR-027 |
| No external connection during SCANNING/FINALIZING; all tunnels terminated before scanners start | Verified (ST-NET-02, ST-NET-10 with timestamps) | `engine_check` |
| Gateway not a generic proxy | Verified outside windows (ST-NET-07/08); in-window matrix verified at unit level | `net_check.log`, unit tests |
| No Docker socket, privileged mode or added capabilities | Verified (ST-HARD-01) | `harden-check` |
| No secrets in logs | Verified for the admin and drift passwords (S4) and the worker secret. Backend access log removed (bug fixed); nginx logs without query strings. | `gate_check.log`, `test_logging.py` |
| Browser enforcement of the SonarQube CSP and COOP | **Not verified** (H-27, manual browser check) | — |

## 10. Resource usage

| Measurement | Value |
|---|---|
| Memory at rest after `make up` (existing volumes) | **1.72 GiB**: SonarQube 1.54, PostgreSQL 0.08, backend 0.05, scanner 0.05, frontend 0.01. Target ≤ 3 GiB. |
| Memory at rest after the test runs | 1.69 GiB |
| Peak during the engine integration, summed per sample | **3.06 GiB** (3,130 MiB). Scanner 1,504 MiB, caused by the deliberate `memory-hog` tool, bounded by `RLIMIT_AS` 1.5 GiB. Target ≤ 6 GiB. |
| Backend / frontend peak | 52 MiB / 10 MiB (limits 512 MiB / 64 MiB) |
| Images | backend 201 MB, scanner 201 MB, frontend 102 MB |
| Volumes | `sonarqube_data` 627 MB, `postgres_data` 142 MB |
| `make up`, existing volumes | 144 s until the gate is open |
| First start on empty volumes | 511 s until the gate is open. The host was loaded: Docker Desktop was shared with other projects, and SonarQube's Elasticsearch showed ~1 s GC pauses. The Phase 01 measurement was 174 s. |
| Gate reopen | after a SonarQube restart: 272 s; after a backend restart: 30 s |
| CPU at rest | backend and scanner < 1 %. Short backend spikes during the 30 s re-verification of the test overlay (production: 300 s). |

H-24, the 1 GiB snapshot with real tools, remains a Phase 03 measurement.

## 11. Risks and limitations

1. **Same-origin SonarQube (T-27).** It is mitigated but not eliminated. ADR-028 needs a decision before Phase 03
   puts untrusted analysis data into SonarQube.
2. **H-27, browser behaviour.** CSP and COOP enforcement, and SonarQube UI usability under the extra CSP, were
   verified only at HTTP level. A manual browser walkthrough is needed.
3. **H-28.** Peer-address identity relies on `cap_drop: ALL` and Docker bridge behaviour. It is supported by tests,
   not proven.
4. **Availability trade-off of the gate.** Under CPU contention, SonarQube briefly reported a non-UP status: the
   Elasticsearch GC pauses. The gate closed for about 12 s and reopened after re-verification. This is correct
   fail-closed behaviour, but `/sonarqube/` can flicker to 503 on a loaded host.
5. **H-26** (frontend egress on native Linux) is still open. On Docker Desktop the frontend has a route out
   (accepted in ADR-025).
6. **Untested at integration level.** Partly a sampling limit:
   - a real Docker daemon restart (not allowed on a shared host);
   - a 200 MiB upload through nginx;
   - the in-window SSRF matrix (unit level only).
7. **Consolidated integration run pending** (§7.3).
8. **Tool processes run with the worker's UID.** They can read the verifier, which is useless, but not the worker's
   memory or environment. A separate UID is impossible without `setuid` capabilities (H-23 history).
9. **RR-1…RR-8** are unchanged. RR-3 (SonarQube remanence) is untouched: no real analysis data yet.
10. **Deviations from the documents, all recorded.**
    - nginx allows 201 MiB on `POST /api/uploads` only: the 200 MiB file plus the multipart envelope. Every other
      route gets 1 MiB. The exact 200 MiB cap is enforced on the stream.
    - The upload worker path is `/uploads/{id}` instead of `/jobs/{id}/intake`, because the upload precedes the job.
      The docs are updated.
    - The Trivy registry list in code is aligned with ARCHITECTURE §9: `googlecode.l.googleusercontent.com` was
      added. H-06 stays provisional until Phase 03.
    - `up.sh` no longer sequences the frontend after the bootstrap; the gate replaces that.
    - `scanner.env` was deleted by `make bootstrap`. It was an obsolete copy of the secret.

## 12. Acceptance criteria

| Criterion (IMPLEMENTATION-PLAN Phase 02 and the owner's message) | Status |
|---|---|
| Five containers, no own database, no real scanners, no providers, minimal frontend | Met (no frontend change) |
| FR-ANL / FR-RET behaviour with the fake adapter (sequential execution, rejection of a concurrent analysis, all outcomes, cancel, timeouts, retention with a fake clock, discard, crash recovery) | Met: unit tests and integration |
| Cancel: process group gone ≤ 10 s, workspace wiped ≤ 15 s | Met. CANCELLED about 1 s after the request, workspace wiped before the terminal phase. |
| No workspace survives discard, expiry, cancel, failure or restart | Met: unit tests; `/workspaces` empty after restarts |
| Gateway: 100 % of the ST-NET matrix refused outside windows; ST-NET-02…11 | Met. In-window cases at unit level (§7.4). |
| Coverage ≥ 90 % on egress, analyses, sandbox; ≥ 80 % elsewhere | Met: 96 / 93 / 97; totals 90 / 95 |
| Phase 01 regressions | Met: `check`, `harden`, `net`, `swap`, `measure` |
| Corrections 1.1–1.5 | Met. 1.4 has a residual risk, with ADR-028 for decision. |
| No commit, push or merge | Met |
| No secrets, no unpinned dependency, no "validated" claim without evidence | Met. `coverage` is pinned with hashes, dev-only. H-27 and H-28 are marked as hypotheses. |

## 13. GO/NO-GO for Phase 03

**Recommendation: conditional GO.** The engine, the gateway and the Phase 01 corrections are implemented and
supported by evidence. Before Phase 03 starts, or at the latest before it analyses any untrusted repository:

1. **Owner decision on ADR-028.** Choose the separate SonarQube origin (option C or B), or explicitly accept option A
   with the T-27 residual risk.
2. **Owner approval of ADR-027** (network identity and verifier) and of the dev-only `coverage` dependency.
3. **One consolidated integration run:** `DSP_PUBLIC_PORT=3100 make up-test && DSP_PUBLIC_PORT=3100 make test-int`.
   It is expected to be green, given §7.3.
4. **A manual browser check of `/sonarqube/` (H-27):** the UI works, the CSP is enforced, and the COOP split holds.

None of these conditions blocks the start of Phase 03 planning. Phase 03 was not started.
