# Phase 01 — Docker Foundation: Implementation Report

> Date: 2026-12-07. Branch: `feat/phase-01-docker-foundation` (uncommitted, as instructed). Author: AI assistant,
> for owner review. Scope: IMPLEMENTATION-PLAN "Phase 01". Nothing from Phase 02 or later was implemented.
> Every result below was produced by a command run on the development workstation; raw logs are in
> `reports/local/` (git-ignored, workstation only). Only synthetic data was used.

## 1. Executive summary

The five-container stack (`frontend`, `backend`, `scanner`, `sonarqube`, `postgres`) is implemented, hardened and
running on Windows 11 + Docker Desktop (Engine 29.7.2, WSL2). All Phase 01 tests pass:

- hardening: ST-HARD-01/02, 83 assertions;
- network isolation and the communication matrix: ST-NET-01, ST-SQ-05, 48 assertions;
- SonarQube bootstrap: ST-SQ-03, telemetry and update centre off, anonymous read-only;
- swap protection: ST-DATA-03;
- static checks and unit tests (61 tests);
- the resource baseline: PT-01, PT-05.

Measured results:

| Metric | Target | Measured |
|---|---|---|
| Stack memory at rest (PT-01) | ≤ 3 GiB | **1.70 GiB** (6 samples, stable) |
| Cold start from empty volumes, images present (PT-05) | ≤ 4 min | **174 s** (after `make reset`) |
| Warm start (`make down` → `make up`) | — | 120 s |
| `docker compose restart` | — | 77 s |

**Four findings need an owner decision before Phase 02.** None adds a container or a dependency.

| ID | Finding | Status |
|---|---|---|
| F-01 | Docker cannot publish a port from a container that is only on `internal` networks. The approved topology (frontend only on internal networks) cannot work as written. | **ADR-025 Proposed**: frontend-only `public` network |
| F-02 | `nginx-unprivileged` (ADR-012) had no patched release (1.30.6, 9 CVEs). | **ADR-026 Proposed**: official `nginx:1.30.8`, run as UID 101 |
| F-03 | The scanner and SonarQube can reach `backend:8000` over `core`. | T-25 registered; fix planned in Phase 02 (ST-NET-11) |
| F-04 | A separate tool UID in the scanner is impossible with `cap_drop: ALL` + `no-new-privileges` (H-23). | Fallback applied and verified; design review stays open |

Other findings (F-05 to F-12, §9) were fixed and re-verified, or are documented as owner actions on the host. The
largest is F-05: a SonarQube Compute Engine crash caused by a too-small temp tmpfs, found during validation and fixed.

**Recommendation: GO for Phase 02**, conditional on owner approval of ADR-025 and ADR-026 (§11).

## 2. What was implemented

| Plan task | Implementation |
|---|---|
| 1. Pins | All images pinned `tag@sha256` (multi-arch index digest). Python deps hash-locked (`--require-hashes --no-deps`). npm lockfile with integrity, `npm ci --ignore-scripts`. Recorded in `VERSIONS.md`. |
| 2. `compose.yaml` | Five services. Networks `edge`, `sonar-ui`, `core`, `db` internal, `egress` (backend only), plus `public` (frontend only, ADR-025 proposed). Scanner only on `core`. tmpfs with size/mode/uid/`noexec`. `mem_limit == memswap_limit`, `cpus`, `pids_limit`, `ulimits core 0`. Health checks, `depends_on: service_healthy`. `local` log driver with rotation. Only `127.0.0.1:3000:8080` published. |
| 3. Hardening | Non-root everywhere, `cap_drop: ALL`, `no-new-privileges`, **read-only root filesystem on all five** (H-08), no Docker socket, no privileged mode, no devices, no host namespaces. |
| 4. Frontend skeleton | Vite + React (strict TS) → official nginx run as UID 101 (ADR-026 proposed). Strict CSP and security headers. Host allowlist (400 otherwise). `/api` and `/sonarqube` proxies with Docker DNS resolver. `client_max_body_size 200m`. Access log without query strings. Internal health endpoint on `127.0.0.1:8081`. |
| 5. Backend skeleton | FastAPI `/api/health`. Redacting JSON logger. ADR-024 guards as a pure function + ASGI middleware. One Uvicorn worker. No proxy headers, no server header. OpenAPI only in development. |
| 6. Scanner skeleton | Worker API: `/livez` (unauthenticated, for the health check) and `/health` (Bearer secret, constant-time compare). H-23 fallback: secret only in the worker's environment, popped at start, process non-dumpable, `scrubbed_env()` allowlist for future tools. `/workspaces` tmpfs 0700. |
| 7. SonarQube config | `sonar.web.context=/sonarqube`, telemetry off, update centre off (environment). `sonar.forceAuthentication=false` and default visibility private (bootstrap). Heaps tuned (web 384m, CE 512m, search 512m + 256m direct); heap dumps disabled. File logs on tmpfs with rolling. Temp in the data volume (F-05). JDBC password read from the secret file by an entrypoint wrapper. |
| 8. Resource baseline | `deploy/scripts/measure.sh`, results in §8. |
| 9. Bootstrap | `deploy/scripts/bootstrap.sh`: CSPRNG secrets, first run only. `backend/app/sonar/bootstrap.py` (stdlib HTTP, only `http://sonarqube:` allowed, no redirects): wait for UP → replace the default admin password (idempotent) → settings → **verify**: default password rejected; anonymous users cannot create projects, read `system/info`, generate tokens or change settings; effective telemetry, update-centre and visibility values read from `system/info`. |
| 10. Preflight | `deploy/scripts/preflight.sh` (read-only): Engine ≥ 26, Compose ≥ 2.24, cgroup v2, kernel settings via a no-network probe container, memory and swap warnings, disk, port 3000 owner, WSL2 notes. |
| 11. Checks | `harden-check.sh` (ST-HARD-01/02), `net-check.sh` (ST-NET-01, ST-SQ-05, matrix, worker auth, H-23, H-01, ST-WEB-01/08 partial), `swap-check.sh` (ST-DATA-03), `measure.sh` (PT-01), `check.sh` (static checks and unit tests). |
| 12. Makefile and repo files | `preflight bootstrap up down logs ps reset check harden-check net-check swap-check test-sec measure`. `.gitignore`, `.gitattributes`, `.editorconfig`, `.dockerignore` files. |
| 13. Runbook | `docs/RUNBOOK.md` (draft): owner conditions, host requirements, first start, operations, reset, Linux / Docker Desktop / WSL2 Engine notes, troubleshooting, secrets. |

Ordered start (`deploy/scripts/up.sh`):
1. preflight;
2. secrets (first run only);
3. build;
4. `postgres`, `sonarqube`, `backend`, `scanner` until healthy;
5. SonarQube bootstrap;
6. `frontend`.

The only published service starts after the default SonarQube password has been replaced.

## 3. Files created and modified

**Created:**

- Root: `Makefile`, `VERSIONS.md`, `.gitignore`, `.gitattributes`, `.editorconfig`.
- `deploy/`:
  - `compose.yaml`;
  - `nginx/nginx.conf`, `nginx/entrypoint.sh`, `nginx/snippets/spa-headers.conf`;
  - `secrets/README.md` (the secret files themselves are git-ignored);
  - `scripts/` `lib.sh`, `preflight.sh`, `bootstrap.sh`, `up.sh`, `reset.sh`, `harden-check.sh`, `net-check.sh`, `swap-check.sh`, `measure.sh`, `check.sh`.
- `backend/`:
  - `Dockerfile`, `.dockerignore`, `pyproject.toml`, `requirements.lock`, `requirements-dev.lock`;
  - `app/main.py`, `app/healthcheck.py`, `app/core/config.py`, `app/core/logging.py`, `app/core/guards.py`, `app/sonar/bootstrap.py`;
  - `tests/test_guards.py`, `tests/test_logging.py`, `tests/test_sonar_bootstrap.py`.
- `scanner/`:
  - `Dockerfile`, `.dockerignore`, `pyproject.toml`, the two locks;
  - `engine/__main__.py`, `engine/healthcheck.py`, `engine/process_security.py`, `engine/worker_api/app.py`;
  - `tests/test_worker.py`.
- `frontend/`: `Dockerfile`, `Dockerfile.dockerignore`, `package.json`, `package-lock.json`, `index.html`, `tsconfig.json`, `vite.config.ts`, `src/main.tsx`, `src/App.tsx`, `src/styles.css`.
- `docs/`: `RUNBOOK.md`, `reviews/PHASE-01-IMPLEMENTATION-REPORT.md` (this file).

**Modified:**

| File | Change |
|---|---|
| `docs/THREAT-MODEL.md` | Owner decisions RR-1…RR-8; T-25, T-26; traceability |
| `docs/DECISIONS.md` | ADR-021 RR-1 condition (terminate tunnels); ADR-025 and ADR-026 proposed |
| `docs/ROADMAP.md` | Status; R-14, R-20, R-27; owner conditions |
| `docs/reviews/PHASE-00-FINAL-REVIEW.md` | Final approval and risk decisions |
| `docs/REQUIREMENTS.md` | P-04 decided |
| `docs/IMPLEMENTATION-PLAN.md` | Hypothesis outcomes; H-24…H-26; Phase 02 gateway conditions; ST-NET-11; Phase 03 carry-over |
| `docs/TESTING-STRATEGY.md` | ST-NET-10, ST-NET-11 |
| `docs/ARCHITECTURE.md` | Status; `public` network (pending ADR-025); H-03/H-04 outcomes; SonarQube temp location |
| `docs/SECURITY.md` | §9 SonarQube temp row |
| `README.md` | Status, document index, quick start |
| `CLAUDE.md` | Current phase, RR-1 invariant |

## 4. Component versions

Full table with digests in `VERSIONS.md`.

| Component | Version | Notes |
|---|---|---|
| SonarQube Community Build | 26.12.0.136340 | Java Temurin 25.0.5.1+2; Ubuntu 24.04 base |
| PostgreSQL | 17.12 (alpine 3.24) | JDBC driver 42.7.15 (reported by SonarQube) |
| nginx | 1.30.8 (alpine 3.24), official image as UID 101 | ADR-026 proposed |
| Python | 3.13.18 slim (Debian 13) | FastAPI 0.165.2, Starlette 1.10.0, Uvicorn 0.55.0, Pydantic 2.14.4 |
| Node (build only) | 24.23.0 alpine | React 19.3.1, Vite 8.4.1, TypeScript 7.0.2; 70 packages, `npm audit` 0 |
| Check tools (containers) | uv 0.13.13, Hadolint 2.15.1, ShellCheck 0.12.0 | Nothing installed on the host |
| Runtime tested | Docker Desktop, Engine 29.7.2, Compose 5.4.0, WSL2 kernel 6.18.58.1, cgroup v2 | Windows 11 Pro 26200 |

## 5. Architecture as implemented

| Service | Networks | Published | User | Limits (mem = memswap / CPU / PIDs) | Writable paths |
|---|---|---|---|---|---|
| frontend | `public`, `edge`, `sonar-ui` | `127.0.0.1:3000→8080` | 101 | 64 MiB / 0.25 / 64 | `/tmp` tmpfs 16m |
| backend | `edge`, `core`, `egress` | — | 10001 | 512 MiB / 1.0 / 128 | `/tmp` tmpfs 64m |
| scanner | `core` | — | 10001 | 2816 MiB / 2.0 / 512 | `/workspaces` tmpfs 1280m (0700), `/tmp` 64m |
| sonarqube | `sonar-ui`, `core`, `db` | — | 1000 | 2560 MiB / 2.0 / 2048 (nofile 131072, nproc 8192) | volumes `data` (incl. temp), `extensions`; logs tmpfs 96m; `/tmp` 64m |
| postgres | `db` | — | 70 | 512 MiB / 0.5 / 128 | volume `postgres_data`; socket dir tmpfs; `/tmp` 64m |

**Secrets** (files in `deploy/secrets/`, git-ignored, mounted read-only):

| Service | Secrets |
|---|---|
| postgres | `postgres_password` |
| sonarqube | `postgres_password` |
| backend | `sonarqube_admin_password`, `worker_secret` |
| scanner | `worker_secret` in its environment only (H-23 fallback); no secret files |
| frontend | none |

**Deviations from the approved design** (all reported, none silently accepted):

| Deviation | Reason | Status |
|---|---|---|
| `public` network | F-01 | ADR-025, Proposed |
| Official nginx instead of `nginx-unprivileged` | F-02 | ADR-026, Proposed |
| SonarQube temp in the data volume instead of tmpfs | F-05 | Inside ADR-022: SonarQube storage is on named volumes; RR-3 covers it |
| No separate tool UID | F-04 | H-23 fallback |

## 6. Tests and results

| Test | What | Result | Evidence |
|---|---|---|---|
| `docker compose config` | Compose file valid | PASS | `check.sh` |
| Hadolint ×3 | Dockerfiles | PASS | `check.sh` |
| ShellCheck | All deploy scripts | PASS | `check.sh` |
| Backend unit | ruff, ruff format, mypy --strict, pytest | PASS, **46 tests** | `check.sh` |
| Scanner unit | Same | PASS, **15 tests** | `check.sh` |
| Frontend build | `tsc` strict + Vite | PASS | `check.sh` |
| Secrets not in git | `check-ignore`, `ls-files` | PASS | `check.sh`, §7.6 |
| Image builds | 3 local images | PASS | `up.sh` |
| 5 containers healthy | Health checks | PASS | §7.1 |
| ST-HARD-01 | 15 assertions × 5 services | PASS (83 PASS lines incl. ST-HARD-02 and the summary, 0 FAIL) | `make harden-check` |
| ST-HARD-02 | Only `127.0.0.1:3000` listens; 8000/8080/8081/9000/5432 not published | PASS | `make harden-check` |
| ST-NET-01 | Scanner: no TCP egress, no external DNS (incl. `host.docker.internal`) | PASS | `make net-check` |
| ST-SQ-05 | SonarQube: no egress, cannot resolve `update.sonarsource.com` | PASS | `make net-check` |
| PostgreSQL egress | None | PASS | `make net-check` |
| Communication matrix | Allowed paths work; frontend→scanner/postgres, backend→postgres, scanner→postgres/frontend, postgres→backend refused | PASS (+2 WARN, see F-03, T-26) | `make net-check` |
| Worker auth | `/health`: 401 without secret, 401 wrong secret, 200 correct | PASS | `make net-check` |
| H-23 checks | `/proc/1/environ` unreadable to a same-UID process; no secret on the command line; no secret files | PASS | `make net-check` |
| H-01 | `/sonarqube` via nginx | PASS | `make net-check` |
| ST-WEB-01/08 (partial) | Host allowlist (`evil.example`, no port → 400); CSP, nosniff, Referrer-Policy, COOP; no nginx version; API `no-store`, no CORS headers; cross-origin JSON write → 403 | PASS | `make net-check` |
| ST-SQ-03 | Default admin password rejected | PASS | bootstrap report §7.3 |
| SonarQube config | Telemetry off, update centre off, forceAuthentication false, default visibility private; anonymous cannot create projects (403), read `system/info` (403), generate tokens (401) or change settings (403) | PASS | §7.3 |
| ST-DATA-03 / H-03 | tmpfs never swapped with `memswap == mem` | PASS | `make swap-check` §7.4 |
| Secrets in logs | Values of all 3 secrets in all 5 containers' logs | 0 occurrences | §7.6 |
| PT-01 | Memory at rest | 1.70 GiB | §8 |
| PT-05 | Cold start | 174 s | §7.5 |
| Stop / start / restart | Data persists, bootstrap idempotent | PASS | §7.5 |
| Reset | Refuses without confirmation; removes only `dsp`; pristine; restart from zero works | PASS | §7.5 |

**Not tested in Phase 01:**

- Linux smoke test (no Linux host available);
- H-26 (needs native Linux);
- a manual browser walkthrough of the SonarQube UI (the HTTP-level checks pass);
- peak memory during the cold start (only the steady state was sampled).

## 7. Evidence (excerpts)

### 7.1 Ordered start and health

`up.sh`, warm volumes, after the F-05 fix:

```
[PASS] preflight passed
[PASS] secrets present and git-ignored
 Container dsp-sonarqube-1 Healthy
Bootstrapping SonarQube
[PASS] SonarQube bootstrap verified (default admin password rejected, anonymous users read-only)
 Container dsp-frontend-1 Healthy
[PASS] stack healthy in 172s -> http://127.0.0.1:3000
backend   Up (healthy) 8000/tcp | frontend Up (healthy) 127.0.0.1:3000->8080/tcp | postgres Up (healthy) 5432/tcp
scanner   Up (healthy) 8080/tcp | sonarqube Up (healthy) 9000/tcp
```

### 7.2 Hardening and network (final run on the post-reset stack)

```
harden-check: rc=0, 83 PASS, 0 FAIL      net-check: rc=0, 48 PASS, 2 WARN, 0 FAIL
[PASS] scanner: networks exactly [dsp_core]
[PASS] host listener on port 3000 is loopback only (got: 127.0.0.1:3000)
[PASS] scanner -> 1.1.1.1:443 (TCP) refused
[PASS] scanner cannot resolve github.com
[PASS] sonarqube cannot resolve update.sonarsource.com
[PASS] all SonarQube page assets are under /sonarqube/ (31 assets)
[PASS] same-UID process cannot read the worker's /proc/1/environ
[WARN] frontend -> 1.1.1.1:443 reachable: the publish network has a route out on this runtime (see ADR-025, H-26)
[WARN] scanner -> backend:8000 reachable over 'core' (API source restriction planned for Phase 02, see report F-03)
```

### 7.3 SonarQube bootstrap report

From the post-reset instance:

```json
{"admin_password": "unchanged", "passed": true, "checks": {
  "default_admin_password_rejected": true, "force_authentication": "false",
  "telemetry_enable": "false", "updatecenter_activate": "false", "default_project_visibility": "private",
  "anonymous_logged_in": false, "anonymous_status_http": 200, "anonymous_project_create_http": 403,
  "anonymous_system_info_http": 403, "anonymous_token_generate_http": 401, "anonymous_settings_set_http": 403}}
```

`system/info` (admin, read inside the backend container) also showed:

- `sonar.web.context=/sonarqube`;
- `sonar.path.temp=/opt/sonarqube/data/temp`;
- Edition Community 26.12.0.136340;
- database PostgreSQL 17.12.

### 7.4 Swap protection (ST-DATA-03)

```
control:  swap peak 259862528 bytes, written 384 MiB, OOMKilled=false exit=0
platform: swap.max=0, swap peak 0 bytes, written 128 MiB, OOMKilled=true exit=137
[PASS] control swapped: the probe detects swapping
[PASS] platform: memory.swap.max = 0
[PASS] platform: tmpfs pages never swapped (swap.current stayed 0)
[PASS] platform: writer stopped at the limit (OOMKilled=true) instead of swapping
```

### 7.5 Lifecycle and reset

```
STOP: containers left 0; volumes kept: dsp_postgres_data dsp_sonarqube_data dsp_sonarqube_extensions
START: up rc=0 elapsed=120s; bootstrap "admin_password": "unchanged", "passed": true
RESTART (docker compose restart): healthy 5/5 in 77s; bootstrap unchanged/passed; GET / -> 200; SonarQube UP
RESET without confirmation: [ERROR] refusing to reset without confirmation; rc=1; dsp containers still present: 5
RESET (DSP_CONFIRM_RESET=yes): [PASS] no dsp containers, networks or volumes remain; secrets kept
  non-dsp containers running: 6 before, 6 after (nothing outside the project touched)
COLD START from empty volumes: [PASS] stack healthy in 174s; bootstrap passed
  SonarQube server id: 46AF5D23-AaJPSCyr4daZjR5-BMwe before reset -> 46AF5D23-AaJPafY6ucB217tEYjRX after (fresh instance)
  sonarqube restarts=0, "No space left"/ERROR lines: 0
```

### 7.6 Secrets

- Logs:
  - 0 occurrences of any secret value in the logs of all five containers;
  - the scan printed counts only.
- Git: `git check-ignore` reports every secret file ignored; `git ls-files deploy/secrets` is empty.
- In the containers:
  - root-owned, read-only, minimal per service (§5);
  - Docker Desktop shows the mode as `r-xr-xr-x`;
  - the scanner has no `/run/secrets`.
- On the host (NTFS): see F-10.

### 7.7 Logging (H-22)

All five services use the `local` log driver with `{"max-file":"3","max-size":"10m"}`, and `docker logs` works.

## 8. Real resource consumption

**Memory and CPU at rest (PT-01).** Six samples, 07:24 UTC, more than 10 minutes after all services were healthy:

| Service | Memory | Limit | CPU % (range) | PIDs |
|---|---|---|---|---|
| sonarqube | 1.494–1.495 GiB | 2.5 GiB | 1.5–16.6 | 170 |
| postgres | 121.6–122.2 MiB | 512 MiB | 0.0–0.6 | 26 |
| backend | 44.0–45.4 MiB | 512 MiB | 0.2–0.3 | 2 |
| scanner | 37.6–39.0 MiB | 2.75 GiB | 0.2 | 2 |
| frontend | 3.8–4.3 MiB | 64 MiB | 0.0 | 2 |
| **Total** | **1.70 GiB** | | | |

That leaves 1.3 GiB under the 3 GiB target (H-25 confirmed at rest). Memory during analyses is Phase 03 (H-24, PT-02/03).

**Disk:**

| Item | Size |
|---|---|
| Image `sonarqube` | 1024 MB |
| Image `postgres` | 117 MB |
| Image `dsp/backend` | 49 MB |
| Image `dsp/scanner` | 49 MB |
| Image `dsp/frontend` | 29 MB |
| Volume `dsp_sonarqube_data` | 628 MB: ES 28 MB, `web/deploy/plugins` 286 MB, `temp` 286 MB |
| Volume `dsp_postgres_data` | 142 MB |
| Volume `dsp_sonarqube_extensions` | ~1 KB |
| Container writable layers | ≤ 12 KB each (read-only root filesystems) |

Image sizes are `docker image inspect` content sizes. The `make check` build/test images (`dsp/*:test`, `dsp/frontend:build`, ~1.2 GB together) are development artefacts that can be removed.

**Start-up times:**

| Run | Time | Conditions |
|---|---|---|
| Cold, empty volumes, after `make reset` | **174 s** | |
| Warm | 120 s | |
| Restart | 77 s | |
| First cold start of the session | **12 min 21 s** until SonarQube UP, then the F-05 crash | Windows host had 0.12–0.25 GB free RAM; heavy CPU throttling (Hikari "clock leap 2m9s", Elasticsearch GC overhead warnings); other projects' containers running |

The difference shows that start-up time depends strongly on host memory pressure (F-12).

## 9. Risks, limitations, open hypotheses

### 9.1 Findings

| ID | Finding | Action | Status |
|---|---|---|---|
| F-01 | Port publishing from internal-only networks is impossible (verified) | ADR-025: frontend-only `public` network, masquerade off | **Owner approval needed** |
| F-02 | `nginx-unprivileged` 1.30.6 vulnerable (CVE list in ADR-026) | Official `nginx:1.30.8` as UID 101 | **Owner approval needed** |
| F-03 | Scanner/SonarQube can call `backend:8000` over `core`, forging headers (T-25) | Phase 02 task 7: API source restriction, ST-NET-11 | Planned; no business endpoints exist yet |
| F-04 | A separate tool UID is impossible with `cap_drop: ALL` + `no-new-privileges` (H-23) | Fallback implemented and verified (§6) | Open for the Phase 02/03 process-separation review |
| F-05 | SonarQube CE crashed: `Fail to unzip plugin … No space left on device` on the 256 MiB temp tmpfs (exploded plugins ~286 MiB per process) | `SONAR_PATH_TEMP` moved into `sonarqube_data` (on tmpfs it would also count against `mem_limit`). SECURITY §9 row added; CE temp lifecycle to verify in Phase 03. | **Fixed**, verified (restarts 0) |
| F-06 | Frontend has an outbound route on Docker Desktop (T-26) | nginx makes no outbound calls; H-26 on Linux | Accepted as part of ADR-025 if approved |
| F-07 | The first bootstrap's telemetry check accepted `null` (`api/settings/values` does not return environment settings) | Now reads `system/info`; fails on `null`; 3 new tests | **Fixed**, verified on the instance |
| F-08 | `harden-check` falsely reported core dumps enabled (JSON key order) | Order-independent check, negative-tested | **Fixed** |
| F-09 | `net-check` aborted under Git Bash (`curl -o /dev/null` with path conversion off → exit 23) | `DSP_NULL` in `lib.sh` | **Fixed** |
| F-10 | On NTFS, the POSIX modes of `deploy/secrets` are emulated. The inherited ACL on this workstation also gives read access to a local group `CodexSandboxUsers`. | Not changed (host configuration). RUNBOOK §8 explains how to check. | **Owner action** |
| F-11 | Docker Desktop's VM has 2 GiB swap. Containers cannot use it (verified), but other VM processes can (RR-7). | RR-7 condition: `swap=0` in `.wslconfig` before sensitive use (not changed by the platform) | **Owner action** |
| F-12 | Host memory pressure (Windows 9.85 GB, 0.12–0.25 GB free; VM 4.73 GiB) made the first cold start take 12 min. | R-27. Raise WSL `memory` before Phase 03 benchmarks, or use a Linux host. | **Owner action** |

### 9.2 Limitations

- **Start order:** the guarantee that the default SonarQube password is never reachable through `127.0.0.1:3000` holds only when the stack is started with `make up`. A bare `docker compose up` after a reset would start the frontend before the bootstrap. Documented in RUNBOOK §3.
- **Internal window:** while the bootstrap is pending, `admin/admin` is reachable on `core` from the backend and the scanner. No untrusted content exists at that point: no analysis can run before the stack is up.
- **SonarQube's own CSP:** it is served as-is through nginx and includes `img-src *` and `connect-src http: https:`. The container has no egress, so only the operator's browser is affected. To revisit in Phase 06/07.
- **Dev-only warning:** Starlette deprecates `httpx` in its test client. It does not affect runtime; revisit when the dev locks are next updated.
- **Image vulnerabilities:** no vulnerability scan of the images yet. Trivy arrives in Phase 03, and the platform will scan itself in Phase 08.

### 9.3 Hypotheses

| ID | Status |
|---|---|
| H-01 | **Confirmed** (HTTP level) |
| H-03 | **Confirmed** (Docker Desktop) |
| H-04 | **Confirmed** (Docker Desktop) |
| H-07 | **Confirmed** (this workstation, `vm.max_map_count=1048576`, no host change) |
| H-08 | **Confirmed** |
| H-22 | **Confirmed** (Docker Desktop) |
| H-23 | **Fallback applied** |
| H-25 | **Confirmed at rest** |
| H-26 | **Open** (native Linux) |

Details: IMPLEMENTATION-PLAN, "Phase 01 outcomes". Linux confirmation of H-03, H-04 and H-22 is scheduled for Phase 08.

## 10. Acceptance criteria

| Criterion (IMPLEMENTATION-PLAN Phase 01) | Status | Evidence |
|---|---|---|
| `make up` on a clean machine → 5 healthy services in ≤ 4 min (images present) | **Met** (174 s from empty volumes), with the caveat that the first start under extreme host memory pressure took 12 min (F-12) | §7.5, §8 |
| ST-HARD-01/02 and ST-NET-01 pass; scanner cannot resolve or reach any external host | **Met** | §7.2 |
| Stack at rest ≤ 3 GiB | **Met** (1.70 GiB) | §8 |
| SonarQube: default admin rejected, telemetry off, anonymous users can only browse | **Met** | §7.3 |
| No secrets in git; `make reset` returns to a pristine state | **Met** | §7.5, §7.6 |
| Each Phase-01 hypothesis confirmed or fallback applied and documented; port 3001 fallback only if H-01 fails | **Met** (H-23 fallback; H-26 open for Linux; 3001 not used) | §9.3 |
| Tests: compose config, Hadolint, ST-HARD-01/02, ST-NET-01, ST-SQ-03, ST-SQ-05, ST-DATA-03, PT-01, PT-05; Windows smoke test | **Met** | §6 |
| Linux smoke test "when a Linux host is available" | **Not done** (no Linux host) | — |
| Brief: no public exposure; 127.0.0.1:3000 kept; no new architectural dependencies; no host/WSL changes; synthetic data only; nothing destructive on existing data | **Met**. Exception, with the owner's authorisation: two containers of another project held port 3000 and were stopped (not removed) for the validation. They are restarted at the end (§11). | — |

## 11. GO / NO-GO for Phase 02

**Recommendation: GO**, conditional on the owner:

1. approving or rejecting **ADR-025** (frontend `public` network). If rejected, an alternative publish design is needed before Phase 02, because the approved topology cannot publish the port;
2. approving or rejecting **ADR-026** (official nginx as non-root);
3. acknowledging the owner actions on the host: F-10 (secrets ACL), F-11 (WSL swap, RR-7 condition) and F-12 (WSL memory, before Phase 03 benchmarks).

**Carried into Phase 02:**

- API source restriction (F-03/T-25, ST-NET-11);
- the egress gateway with RR-1 tunnel termination (ST-NET-02…10);
- the H-23 process-separation review.

**Housekeeping at the end of this phase:**

- the dsp stack was stopped with `make down` (volumes kept);
- the containers `azure-cloudops-cloudops-runtime-1` and `azure-cloudops-cloudops-web-1`, stopped with the owner's authorisation to free port 3000, were started again with `docker start`.

Nothing was committed, pushed or merged. Phase 02 will not start without explicit owner approval.
