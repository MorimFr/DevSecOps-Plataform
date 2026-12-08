# Phase 02 — Scan Engine: Implementation Report

> **Context**
> - Dates: Phase 02 implemented on 2026-12-07 (Appendix A). Final review and gate validation on 2026-12-08 (§1–§12).
> - Branch `feat/phase-02-scan-engine`: HEAD `4e42993` plus the uncommitted final-review changes. Nothing was
>   committed, pushed or merged.
> - Author: AI assistant, for owner review.
> - Scope: the owner's "Phase 02 Final Review & Gate Validation", items 1–6. Phase 03 was not started: no real
>   scanner, no acquisition (git, ZIP extraction, local directories), no provider.
>
> **How the results were produced**
> - Every result in §5–§9 comes from **one consolidated run on one build of the final code**. Results from other
>   builds are not used to approve anything.
> - A code fingerprint was taken at the start and at the end of the run: SHA-256 over every file of `backend`,
>   `scanner`, `frontend`, `shared`, `deploy` and the `Makefile`, excluding `deploy/secrets`. It was `ebb5bd8a7b33ec05` both times.
> - Workstation: Windows 11, Docker Desktop with Engine 29.7.2, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`.
> - Raw logs: `reports/local/phase02/final/` (git-ignored, kept on the workstation).
> - Only synthetic data and fake adapters were used. No real credentials and no real repositories.
>
> **Shared host**
> - The `azure-cloudops` containers hold port 3000. The main stack therefore ran on `DSP_PUBLIC_PORT=3100`, and the
>   gate test used a disposable project, `dspgate`, on port 3101.
> - No foreign container was stopped, restarted or changed.
> - Two earlier integration attempts were cut short when every `dsp` container stopped at once. The owner confirmed
>   the cause: RAM pressure from tests of another project. Nothing from those attempts is used here.

## 1. Executive summary

**Decision: GO for Phase 03**, subject to the owner's gate approval, which includes a decision on ADR-029 (Landlock) (§12).

| Review item | Status | Where |
|---|---|---|
| 1. Approved decisions recorded | Done | §2 |
| 2. ADR-028 option C: SonarQube on `sonar.localhost`, same port | Implemented. Server checks, unit tests and real-browser tests pass. | §3, §7 |
| H-27, H-29 in Chromium and Firefox | **Confirmed** in Edge 158 (Chromium) and Firefox 161: 26/26 browser checks PASS | §7 |
| 3.1 SonarQube cleanup reliability | Implemented and validated against a real SonarQube: pause, recovery, expiry, retention boundary, backend restart | §4.1, §6.2 |
| 3.2 Confirmed closure of the egress gateway | Implemented. Negative and concurrency unit tests, plus ST-NET-10 at integration. | §4.2, §6.4 |
| 3.3 Same-UID isolation of tool processes | Implemented with Landlock. **ADR-029 is Proposed and needs owner approval.** | §4.3, §6.1 |
| 3.4 Workspace cleanup | Wipes are confirmed and retried, and a residual workspace blocks new jobs | §4.4, §6.3 |
| 4. Consolidated validation of the final code | **PASS**: 10/10 steps on one build, code fingerprint unchanged | §5 |
| Coverage floors | Met: `egress` 95 %, `analyses` 93 %, `sandbox` 98 %. Totals: backend 90 %, scanner 95 %. | §8 |
| Resource targets | Met: 1.98 GiB at rest (≤ 3 GiB); peak 3.07 GiB during the integration run (≤ 6 GiB) | §9 |

**Defects found during the review**, all fixed (§4.5):
- **Product bug.** nginx blocked `api/users/current`, so the SonarQube UI could not start ("Application failed to
  start"). The HTTP-level checks had passed. Only the real-browser test exposed it.
- **Gaps in the SonarQube block-list.** The `api/v2` user-management and authorization APIs were not blocked.
- **Test defects.** A timing-dependent gateway unit test, and an isolation probe whose targets did not exist. The probe
  defect meant a "denied" result proved nothing.

## 2. Approved decisions (review item 1)

| Decision | Recorded in |
|---|---|
| **ADR-027** Approved: internal authorization by network identity, worker-secret verifier. **H-28** stays a hypothesis, validated continuously by `net-check` (ST-NET-11) and `harden-check`. | DECISIONS ADR-027, IMPLEMENTATION-PLAN (H-28) |
| **ADR-028** Approved as **option C**: `sonar.localhost` on the platform's published port. **Option B** (second loopback port) is approved only as the fallback if H-29 fails. | DECISIONS ADR-028, ADR-012 amendment |
| **`coverage` 7.18.0** approved as a dev-only dependency, pinned with version and hashes | VERSIONS.md, `requirements-dev.lock` |
| **nginx 201 MiB** body limit approved on `POST /api/uploads` only. The effective per-file limit stays 200 MiB, enforced exactly on the stream. | SECURITY §5.1 |
| Internal route changes approved: worker `/uploads/{id}`, `/internal/sonar-gate`, `/livez` | ARCHITECTURE, IMPLEMENTATION-PLAN (Phase 02 approvals) |
| Deletion of `scanner.env` approved | RUNBOOK, IMPLEMENTATION-PLAN (Phase 02 approvals) |
| Trivy registry list changes approved | ARCHITECTURE §9, IMPLEMENTATION-PLAN (Phase 02 approvals) |

**New proposals for the owner:**
- **ADR-029**, Landlock confinement of tool processes (§4.3). It is implemented, tested and part of this run's
  evidence, but still **Proposed**. It adds no container, privilege, capability or dependency.
- **H-30**: every supported host kernel offers Landlock ABI ≥ 6 (§10).

## 3. ADR-028 option C implementation (review item 2)

| Requirement | Implementation | Evidence |
|---|---|---|
| Platform on `127.0.0.1:3000` by default, `DSP_PUBLIC_PORT` compatible | Only `127.0.0.1:<port>` is published. The nginx entrypoint renders every host and port value from `DSP_PUBLIC_PORT`. | `harden-check`, `net-check` (3100), `gate_check` S1b (3101) |
| SonarQube on `sonar.localhost` on the same port | nginx maps the exact `Host` (with its port) to a virtual host: `127.0.0.1:<port>` and `localhost:<port>` → platform, `sonar.localhost:<port>` → SonarQube | `net-check`, browsers (§7) |
| Five containers | Unchanged: no proxy or container added | `containers.txt`, `harden-check` |
| Anonymous read-only SonarQube | GET/HEAD only (other methods → 405). Login, account, admin, token, user and permission paths → 404, v1 and `api/v2` alike. Exception: `api/users/current`, the anonymous "who am I" call the UI needs to start. | `net-check` (ST-SQ-07), browsers (UI renders) |
| Fail-closed startup | The SonarQube virtual host is behind the backend gate (`auth_request`). The gate is also closed while any cleanup is pending (§4.1). | `gate_check` S1–S6 sampled on the SonarQube origin, `engine_check` |
| SonarQube virtual host never forwards to the platform API | Only `/sonarqube/*` is proxied. `/api/*`, `/internal/*`, `/_dsp/*`, the SPA, `index.html` and `assets` → 404. | `net-check` (ST-WEB-09) |
| Platform virtual host never serves the native UI | `/sonarqube` and `/sonarqube/*` → fixed `302 http://sonar.localhost:<port>/sonarqube/`. No user-controlled part, so no open redirect. | `net-check`, browsers |
| Cookies and credentials not shared | A different host means a separate cookie jar and storage. `Cookie`, `Authorization` and `X-DSP-Request` are stripped toward SonarQube, and SonarQube's `Set-Cookie` is hidden. | `net-check`, browsers (cookies and `localStorage`, both directions) |
| No permissive CORS | No `Access-Control-Allow-*` from any virtual host; SonarQube's own are hidden. The backend never sends CORS headers. | `net-check`, browsers (`fetch` blocked in both directions) |
| Host validation kept | An unknown host, a missing port or another port → 400. An absolute-form request line whose host differs from `Host` → 400. The backend accepts only the platform's `Host`/`Origin` (ADR-024), so a request from the SonarQube origin is refused even if it reached the backend. | `net-check`, `test_guards.py`, `test_api.py` |
| SonarQube origin hardening | CSP `connect-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'`, COOP and CORP `same-origin`, `Referrer-Policy: no-referrer`, `nosniff` | `net-check`, browsers (no CSP violation, framing blocked, opener severed) |
| Separation in a real browser | `deploy/tests/browser_check.py`, standard library only: Chromium through the DevTools protocol, Firefox through WebDriver BiDi, headless, with throw-away profiles | §7 |
| Correct origin for project links | `/api/config` returns `sonarqube_url`. The SPA links only to an `http:` URL whose host is `sonar.localhost`. Phase 03 project links use `Settings.sonar_project_url(id)`, which validates the id and builds `http://sonar.localhost:<port>/sonarqube/dashboard?id=dsp-<id>`. | `test_config.py`, `net-check`, browsers (SPA link) |

**Files changed:**
- nginx: `deploy/nginx/nginx.conf` and `entrypoint.sh`, which render `vhosts.conf`, `listen*.conf` and
  `sonar-redirect.conf`.
- Backend: `core/config.py` (`sonar_origin`, `sonar_public_url`, `sonar_project_url`) and `api/routes.py`.
- Frontend: `App.tsx` (SonarQube link).
- Checks: `net-check.sh`, `gate_check.sh`, `check.sh` (`nginx -t` includes), and the new `browser_check.py`.
- Makefile: `test-browser`.

The interim same-origin mitigations of Phase 02 are gone: the path-scoped CSP and the COOP split. T-27 is closed by
the separate origin.

## 4. Additional corrections (review item 3)

### 4.1 SonarQube cleanup reliability (3.1)

**Design.** The backend's `SonarGate` owns the SonarQube side of discard and expiry. Everything is held in memory; no
database is added (ADR-002).

- **Registry before attempt.** Each cleanup is registered in an in-memory registry *before* it is attempted. It
  leaves the registry only when a **search confirms** that both the token and the project are absent. A DELETE that
  answers 204 while the project still exists is not success.
- **Retries.** Failed attempts are retried with backoff of 2, 5, 10, 30 and 60 s. After 8 attempts the cleanup is
  reported as `FAILED` and still retried. The scanner-side purge has the same threshold.
- **Explicit discard outcome.**
  - `204` only when both sides are confirmed.
  - Otherwise `202 {"cleanup": "PENDING" | "FAILED", "pending": [...]}`.
  - Until confirmation, the analysis view and results answer `410 ANALYSIS_DISCARDED` with the cleanup state, never
    the data.
  - `/api/status` reports the `pending`/`failed` counts.
- **No browsing of discarded projects.** While any cleanup is pending, the gate is closed and the SonarQube origin
  answers 503. A discarded or expired project that still exists cannot be browsed.
- **Reconciliation.** Each time the instance is (re)verified, before the gate opens, a sweep deletes every `dsp-*`
  project and token that does not belong to a live analysis, then retries the registry. Active and retained analyses
  are kept, so the sweep never deletes their projects. After a backend restart the registry is empty and no analysis
  is live, so everything `dsp-*` is swept.

**Tests:**
- `test_gate.py`: confirmed and idempotent cleanup; pending while unavailable, then reconciled; gate closed while
  pending; an unconfirmed delete is not success; a backend restart sweeps everything not live; a failed sweep keeps
  the gate closed.
- `test_manager.py`: discard while SonarQube is down; expiry with a pending cleanup; scanner purge failure threshold.
- `test_api.py`: 202 then 410.
- At integration, against the real SonarQube: §6.2.

### 4.2 Egress gateway closure (3.2)

**Design.**
- **Tunnels are tracked by the gateway, not by their window.** A tunnel stays in the `live` registry from admission
  until its task has ended **and** both of its sockets are confirmed closed. A window that is `None` therefore does
  not mean "closed". Only `quiescent()` does: no window and no live tunnel.
- **`close_window` confirms.** It aborts every live tunnel and waits for that confirmation, at most 5 s. If it
  cannot confirm, it raises `EGRESS_CLOSE_UNCONFIRMED`:
  - nothing is suppressed;
  - the analysis fails and never enters `SCANNING`;
  - no new window opens while any tunnel remains (`EGRESS_NOT_SETTLED`).
- **The acquisition is sealed before the window closes.** From that moment every `CONNECT` is refused, including one
  still connecting when the close starts.
- **Expiry versus explicit close.** Both go through the same idempotent close, so the race cannot report a window
  closed twice or leave a tunnel behind.
- **The decision to scan.** `SCANNING` is entered only when `quiescent()` holds.

**Tests (ST-NET-13, `test_gateway.py` and `test_manager.py`):**
- tunnels tracked beyond their window;
- a tunnel that ignores cancellation → `EGRESS_CLOSE_UNCONFIRMED`;
- both sockets confirmed closed;
- expiry racing two explicit closes;
- `CONNECT`s racing the close never survive;
- a tunnel still connecting when the analysis is sealed;
- an unconfirmed close never reaches `SCANNING`;
- the acquisition is sealed before the window closes.

At integration, ST-NET-10 is in §6.4.

### 4.3 Same-UID isolation of tool processes (3.3, ADR-029 proposed)

**Problem.** Every tool runs under the worker's UID: `cap_drop: ALL` and `no-new-privileges` forbid a second UID.
Process groups, `chmod` and `PR_SET_DUMPABLE` do **not** separate processes of the same UID. Before this change a tool
could:
- write to the snapshot, to another tool's output or home, or to other jobs;
- signal the worker;
- connect to the worker API on loopback.

**Control.** Each tool starts through `engine/sandbox/confine.py`, a standard-library launcher run as `python -I -S`.
The launcher applies a **Landlock** ruleset to itself, then `exec`s `prlimit` and the tool; every descendant inherits
the ruleset.

| Area | Rule |
|---|---|
| Filesystem | Read and execute on system paths. Read-only on the snapshot and the engine code. Read-write only on the tool's own `out`, `work`, `home` and `tmp`. Nothing on other jobs, uploads, `/run/secrets`, `/tmp` or other tools' directories. No `REFER` on the snapshot, so no hard link or move out of it. No FIFO, socket or device creation. |
| TCP (ABI ≥ 4) | `connect` and `bind` are denied except on ports the adapter declares (the gateway, for the acquisition probe only). |
| Scopes (ABI ≥ 6) | No signal to, and no abstract UNIX socket of, any process outside the domain, which includes the worker. |
| Fail closed | Below ABI 3, or if the kernel refuses any rule, the launcher exits 125 and the tool never runs. |

**Supporting controls** (none of them is isolation on its own):
- **Snapshot guard** (`engine/sandbox/snapshot.py`). It records the type, mode, size and inode of every snapshot entry.
  After each tool it restores changed permission bits and fails that tool, discarding its output.
- Tool output is read with `O_NOFOLLOW`, as a regular file only.
- Each tool has its own home and tmp, so it cannot plant configuration for the next tool.
- The process group is killed and orphans are swept.
- The worker stays non-dumpable.

**Real limitations** (residual risk, §10):
- Landlock does not cover `chmod`, `chown`, `utimes` or xattrs. The snapshot guard mitigates this by detecting,
  restoring and failing the tool. The guard is a detection control, not a prevention.
- UDP is not covered by Landlock (ABI 7). The scanner network has no route out and its DNS answers only service names.
- The isolation depends on the host kernel: ABI ≥ 3 is required, ≥ 6 for the signal scope (H-30). This workstation
  offers **ABI 7**.
- A tool can still read the shared read-only snapshot and the system paths. That is its job.

The integrity of scanner configurations has three layers:
- engine code and image-baked configuration are on the read-only root filesystem (`EROFS`) and read-only under
  Landlock;
- per-tool configuration and caches live in the tool's own home, which other tools cannot write;
- ADR-018 still forbids repository-controlled configuration.

**Tests (ST-ISO-01…04):**
- `scanner/tests/test_isolation.py`:
  - rulesets applied in forked children;
  - the `isolation-probe`, `symlink-output` and `orphan-hang` scenarios against real subprocesses;
  - kernel refusals;
  - the launcher's exec path.
- The isolation section of `engine_check.py`: §6.1.

### 4.4 Workspace cleanup (3.4)

**Design.**
- **`remove_tree` confirms.** It returns only when `os.path.lexists` says the path is gone, with up to 3 attempts.
- **Symlinks.** They are unlinked, never followed (`shutil.rmtree` uses `openat`/`unlinkat`); that applies to the
  workspace root itself too.
- **Read-only or untraversable directories** made by a tool get their owner bits back before the retry.
- **Errors are never ignored.** They are collected as exception types only, never file names, and raised as
  `WORKSPACE_WIPE_FAILED` with the residual entry count.
- **The scanner reports, the backend retries.**
  - A job publishes `workspace_wiped=false`.
  - Purge answers 500 until the wipe is confirmed.
  - The backend records "scanner workspace wipe NOT confirmed" in the timeline and retries the purge.
- **New analyses are blocked** while a residual workspace exists. The scanner first tries to remove leftovers. If it
  cannot, it refuses the job with `503 WORKSPACE_RESIDUAL` and reports `residual_workspaces` in its health. The
  maintenance loop keeps retrying.
- **No claim without evidence.** A discard is reported complete only when both the SonarQube and the scanner cleanups
  are confirmed (§4.1).

**Negative tests (ST-DATA-08):**
- `test_workspace.py`:
  - wipe failure reported, never ignored;
  - errors carry no file names;
  - an untraversable tree is removed;
  - a symlinked workspace is unlinked and its target untouched;
  - leftovers are removed while live jobs and uploads are kept.
- `test_jobs.py`:
  - a failed wipe is reported and blocks new jobs;
  - a crash leftover is removed before a new job;
  - `purge-all` reports unconfirmed wipes.
- `test_api.py` (scanner): an unconfirmed purge answers 500.
- `test_manager.py`: an unconfirmed scanner wipe is reported.

### 4.5 Defects found during the review and the validation

| Defect | Found by | Fix |
|---|---|---|
| nginx blocked `api/users/current`, so the SonarQube UI stopped at "Application failed to start". HTTP-level checks had passed. | The browser test (H-29: the UI must render) | The block-list allows exactly `api/users/current`; `api/users/current/x` stays 404. Checked in `net-check`. |
| The `api/v2` user-management and authorization APIs were not in the block-list | Review of the SonarQube 26.x API | `api/v2/users-management` and `api/v2/authorizations` → 404, checked in `net-check` |
| `test_expiry_and_explicit_close_race` was timing-dependent: a 1 s window could expire during setup under coverage | `make check` | Deterministic: long window, explicit expiry call racing two closes |
| The isolation probe targeted another tool that was not selected, so "denied" was `ENOENT`, not a Landlock refusal | Review of the probe's notes | The other tool is selected, the uploads directory exists, and the tests require `EACCES` |
| The `sandbox` coverage floor fell to 86 %: the Landlock code ran only in subprocesses | `make check` | `coverage` subprocess measurement (`patch = fork, _exit, execv`, `parallel`, `combine`) and in-process forked tests. Now 98 %. |
| Files written from the Windows host got CRLF line endings, which ShellCheck reported (SC1017) | `make check` | Converted to LF. Host-side edits now write bytes. |

## 5. Consolidated tests of the final version (review item 4)

One script ran every step in sequence on one build. Code fingerprint `ebb5bd8a7b33ec05` at the start and the end. The test overlay
was used (`DSP_COMPOSE_TEST=1`, synthetic analyses, retention 60 s).

| # | Step (command) | Result | Log |
|---|---|---|---|
| 1 | `make check`: Compose config, Hadolint ×3, ShellCheck, backend and scanner test stages (Ruff, `mypy --strict`, pytest, coverage floors), frontend `tsc` and Vite, `nginx -t`, secrets untracked | **PASS**, 10/10. Backend 277 tests and scanner 183 tests, all passed, none skipped. | `check.log` |
| 2 | `make down`, then `DSP_PUBLIC_PORT=3100 make up-test` (full `dc build`) | **PASS**, healthy and gate open in 89 s (existing volumes) | `up.log`, `images.txt` |
| 3 | `make harden-check` (ST-HARD-01/02) | **PASS**, 84 assertions: 15 per service, plus the published binding and the internal ports | `harden-check.log` |
| 4 | `make net-check` | **PASS**, 120 assertions. 1 known WARN: frontend egress on Docker Desktop (H-26, ADR-025). | `net-check.log` |
| 5 | `make swap-check` (ST-DATA-03) | **PASS**, 5 assertions: `memory.swap.max = 0`, tmpfs never swapped, writer OOM-killed at the limit; the swap-allowed control swapped | `swap-check.log` |
| 6 | `make measure` at rest | 1.98 GiB, taken 2 min after healthy (≤ 3 GiB) | `measure-rest.log` |
| 7 | `DSP_PUBLIC_PORT=3100 make test-int` (`engine_check.py`), with a memory sampler | **PASS**, 129/129 in 5 min 34 s. Peak 3.07 GiB. | `test-int.log`, `peak.log` |
| 8 | `make test-browser` (H-27/H-29) | **PASS**, 26/26: 13 checks × Edge 158 and Firefox 161 | `test-browser.log` |
| 9 | `make measure` after the tests | 1.75 GiB | `measure-after.log` |
| 10 | `make test-gate` (ST-SQ-06), disposable project `dspgate` on 3101 | **PASS**, 26 assertions in S1–S6 (S1b on the `sonar.localhost:3101` origin). 0 invariant violations. `dspgate` removed afterwards. | `test-gate.log` |

**Notes on the run:**
- The `dsp` stack was stopped before step 10, so two SonarQube instances never competed for the shared host's memory.
  It was started again afterwards without a rebuild: healthy in 66 s.
- In step 1 the backend and scanner test stages were rebuilt and executed. The frontend `build` stage and the image
  used for `nginx -t` came from BuildKit's content-addressed cache, because their inputs had not changed since they
  were built. Those layers are the product of exactly these inputs.

The Phase 01 and Phase 02 regressions are in steps 1, 3, 4, 5, 7 and 10. The origin-isolation tests are in steps 4, 8
and 10. The tests of the new corrections are in steps 1 (unit) and 7 (integration).

## 6. Isolation and cleanup evidence (review item 5)

### 6.1 Same-UID isolation probe (ST-ISO-01…03, `engine_check.py`)

Setup:
- The `isolation-probe` tool (`fake-alpha`) runs first. `fake-beta` and `fake-gamma` run after it, so their
  directories exist.
- The scanner reports Landlock ABI 7, on kernel 6.18.58.
- Every action targets an **existing** path, so a denial comes from Landlock.

| Action from inside a tool | Result |
|---|---|
| Write, truncate, create, unlink and rename in the snapshot | Denied: `EACCES` ×5 |
| Hard link out of the snapshot | Denied: `EXDEV`. Landlock refuses `REFER` across rule boundaries. |
| Write through a symlink the tool created in its own directory | Denied: `EACCES` |
| Write another tool's result, plant a file in its home | Denied: `EACCES` ×2. The paths exist: `fake-beta` is selected. |
| List the job directory, the workspaces root, `/run/secrets` | Denied: `EACCES` ×3. Listing the uploads directory: `ENOENT` in this run, because no upload existed yet. The unit test creates the directory and requires `EACCES` (`test_isolation_probe_is_contained`, step 1). |
| Write `/tmp`, write the engine code | Denied: `EACCES` (`/tmp`) and `EROFS` (engine code, read-only root filesystem) |
| Create a FIFO | Denied: `EACCES` |
| Signal the worker | Denied: `EPERM` (Landlock signal scope) |
| Read the worker's `environ` and `mem`, read its fd targets | Denied: `EACCES` ×3 |
| TCP connect to the worker API on loopback | Denied: `EACCES` (Landlock TCP rule) |
| `chmod 000` on a snapshot file (not a Landlock right) | Allowed. Detected and reverted by the worker. The probe was marked `FAILED` ("the tool altered the snapshot: its output is discarded"). |
| Symlink inside its own directory | Allowed (harmless: the write through it is denied) |
| The next tools | `fake-beta` and `fake-gamma` SUCCEEDED on the intact snapshot. No `/tmp` residue in the scanner. |
| Output planted as a symlink to a secret, or as a FIFO (ST-ISO-02) | Never followed or opened. The tool FAILED ("no output file"); nothing secret in the view. |
| Detached grandchild after a timeout and after a cancel (ST-ISO-03) | TIMED_OUT, then CANCELLED. Orphans killed both times, no process left. |
| Residual workspaces after the isolation runs | 0 |

The worker-secret probe from inside a tool (correction 1.2) passed every check: 9 notes, all denied, absent or 0. It covers:
- `/proc/1/environ` and `/proc/1/mem`;
- `/run/secrets`;
- the verifier file;
- the environment;
- the worker API, both on loopback and through the service name.

### 6.2 SonarQube cleanup against the real SonarQube (ST-DATA-07, `engine_check.py`)

The test pauses and resumes only the `dsp` SonarQube container.

| Scenario | Observed |
|---|---|
| Discard with SonarQube up | Project and token present, and the project browsable anonymously (200) on the SonarQube origin. Discard → **204**. Project and token confirmed absent by search; the project URL → 404. |
| Discard while SonarQube is paused | Discard → **202** `{"cleanup": "PENDING", "pending": ["sonarqube"]}`. View and results → **410** `ANALYSIS_DISCARDED` ("cleanup PENDING: sonarqube"). `/api/status` → `pending 1, failed 0`. SonarQube origin → **503** while pending. |
| Recovery after unpausing | Cleanup reconciled: project and token confirmed absent. The SonarQube origin reopened, and the discarded analysis settled to 404. |
| Expiry (retention 60 s) | Analysis purged and its project and token confirmed deleted, about 69 s after the analysis ended |
| Retention boundary: two retained analyses with projects; SonarQube paused until the gate saw it unavailable, then resumed, which forces a re-verification sweep | The re-verification sweep **kept** both retained analyses' projects and tokens, and both analyses were still served (200) after the gate reopened |
| Backend restart | The empty registry and the absence of live analyses mean every orphaned `dsp-*` project and token is swept. Confirmed: none left. The origin reopened after the reconciliation. |

### 6.3 Workspace cleanup

- Unit tests: §4.4, all passing in step 1.
- Integration (step 7):
  - the scanner's health reported 0 residual workspaces after the isolation runs (timeouts, cancels, a tool that
    altered the snapshot);
  - after the scanner and backend restarts, `/workspaces` was empty and no tool process remained.

### 6.4 Egress closure (ST-NET-10, ST-NET-02/06/09)

| Check | Observed |
|---|---|
| ST-NET-02: a tool during `SCANNING` | Direct TCP to `1.1.1.1:443` refused, no DNS, gateway `CONNECT` 403 |
| ST-NET-09: host outside `DSP_EGRESS_GIT_HOSTS` | 400 `EGRESS_HOST_NOT_ALLOWED`; no window opened |
| ST-NET-06: acquisition | `CONNECT github.com:443` allowed in the window, TLS 1.3. Window closed and 0 tunnels afterwards. |
| ST-NET-10: lingering tunnel | Close record `terminated=1, unconfirmed=0`. The tunnel ended at …853.6658, and the first tool started at …853.6892, 23 ms later. Timeline: `window closed (acquisition finished); tunnels terminated=1; open=0` → `SCANNING`. |

The races in review item 3.2 (expiry against close, `CONNECT` against close, a tunnel still connecting, a tunnel ignoring cancellation) cannot be timed deterministically against a live stack. They are covered by the ST-NET-13 unit tests against the real listener (§4.2), all passing in step 1.

## 7. Browser validation (review item 6; H-27, H-29, ST-WEB-10)

`make test-browser` ran headless in every installed browser, each with a throw-away profile, against the stack of
step 2:

| Browser | Engine and driver |
|---|---|
| Microsoft Edge 158 (HeadlessChrome/158) | Chromium, DevTools protocol |
| Mozilla Firefox 161 | Gecko, WebDriver BiDi |

Each check below ran in both browsers:

| Check | Expected | Result |
|---|---|---|
| H-29: `http://sonar.localhost:3100/sonarqube/` resolves without host configuration, and the UI renders (navigation present, page text) | renders | PASS ×2: navigation and project list rendered |
| CSP violations while the SonarQube UI loads | 0 | PASS ×2: none |
| The SonarQube origin carries no cookie after the UI loaded | none | PASS ×2 |
| A cookie and a `localStorage` entry set on one origin are invisible on the other, both ways | not shared | PASS ×2, both directions |
| `fetch` from the SonarQube origin to the platform `/api/status`, and from the platform to SonarQube's `api/system/status` | blocked | PASS ×2: `TypeError`, both directions |
| Same-origin `/api/status` on the SonarQube origin | 404 | PASS ×2 |
| The SPA's SonarQube link points to `http://sonar.localhost:3100/sonarqube/` | yes | PASS ×2 |
| SonarQube framed by a loopback page that also frames a control page | control loads, SonarQube blocked by CSP `frame-ancestors` | PASS ×2: Chromium `chrome-error` attributed to CSP `frame-ancestors`; Firefox `neterror cspBlocked` |
| `window.open` of SonarQube from the platform (COOP) | the opener is severed | PASS ×2: `closed=true` |
| Platform `/sonarqube/` in a browser | redirected to the SonarQube origin | PASS ×2 |

**Limitations of this evidence:**
- **SSH tunnel not exercised.** H-29 through an SSH tunnel follows from the same mechanism: the browser resolves
  `*.localhost` itself, and the tunnel forwards the same single port. It was not exercised here.
- **Other browsers.** Google Chrome is not installed here; Edge is the installed Chromium browser. Safari is
  outside this evidence.

## 8. Final coverage (review item 7)

Measured in step 1. The floors come from TESTING-STRATEGY §3 and are enforced by the Dockerfile test stages.

| Package group | Floor | Measured |
|---|---|---|
| `backend/app/egress` | 90 % | **95 %** |
| `backend/app/analyses` | 90 % | **93 %** (egress and analyses together: 94 %) |
| `scanner/engine/sandbox` | 90 % | **98 %**: `confine.py` 99 %, `runner.py` 99 %, `procs.py` 95 %, `snapshot.py` 100 % |
| Backend total | 80 % | **90 %** |
| Scanner total | 80 % | **95 %**, with subprocess measurement |

Lowest modules:
- backend `main.py`, 51 %: process wiring, exercised at integration;
- `sonar/bootstrap.py`, 69 %: exercised by `test-gate` against a real SonarQube.

The scanner excludes `fake_tool.py`, `egress_probe.py`, `__main__.py` and `healthcheck.py` from measurement. They run
as separate programs and are exercised at integration.

## 9. Resources (review item 8)

| Measurement | Value |
|---|---|
| Memory at rest, step 6 | **1.98 GiB**: SonarQube 1.83, PostgreSQL 0.07, scanner 0.05, backend 0.04, frontend < 0.01. Taken 2 min after healthy, while SonarQube was still warming up. Target ≤ 3 GiB. |
| Peak during the integration run (all five containers summed per sample) | **3.07 GiB** at 01:40:04, during the deliberate `memory-hog` tool: scanner 1.48 GiB, bounded by `RLIMIT_AS` 1.5 GiB. Per-service maxima: SonarQube 1,874 MiB, scanner 1,512 MiB, PostgreSQL 83 MiB, backend 53 MiB, frontend 8 MiB. 60 samples, about every 5 s. Target ≤ 6 GiB. |
| Memory after the tests, step 9 | 1.75 GiB |
| Start with a full rebuild and existing volumes | 89 s until healthy and the gate is open |
| First start on empty volumes (`test-gate` S1) | 117 s until the gate opened. The baseline run took 511 s on a loaded host. |

H-24, the 1 GiB snapshot with real tools, remains a Phase 03 measurement.

## 10. Residual risks (review item 9)

1. **Landlock gaps.**
   - `chmod`, `utimes` and xattrs on the snapshot are detected and reverted, not prevented. The tool is failed.
   - UDP is not covered; the scanner network has no route out.
   - The kernel requirement is H-30: ABI ≥ 6 for full scope. On a host below ABI 3 the tools never run.
2. **ADR-029 is Proposed.** If the owner rejects it, review item 3.3 reopens.
3. **H-28** (peer address as identity) stays a hypothesis, checked continuously by `net-check` and `harden-check`.
4. **SonarQube remanence (RR-3).** Deletion is logical and confirmed by search. Physical erasure in PostgreSQL and
   Elasticsearch is not claimed.
5. **Availability trade-off.**
   - The gate closes while a cleanup is pending or SonarQube is not UP. On a loaded host the SonarQube origin can
     answer 503 for a while.
   - A `FAILED` cleanup keeps it closed until the cleanup succeeds.
   - This is deliberate, fail-closed behaviour.
6. **H-29 scope.** Verified in the installed Chromium and Firefox only. Not through an SSH tunnel, and not in Safari.
7. **H-26** (frontend egress on native Linux) is still open. On Docker Desktop the frontend has a route out (accepted in
   ADR-025).
8. **Not run at integration level:**
   - a real Docker daemon restart, which is not allowed on a shared host;
   - a 200 MiB upload through nginx;
   - the in-window SSRF matrix, covered at unit level.
9. **RR-1…RR-8** are unchanged.

## 11. Acceptance criteria (review item 10)

| Criterion (owner's review message and IMPLEMENTATION-PLAN Phase 02) | Status |
|---|---|
| ADR-028 C: platform on `127.0.0.1:3000` by default, `sonar.localhost` on the same port, `DSP_PUBLIC_PORT`, five containers, anonymous read-only SonarQube, fail-closed startup | Met (§3; `harden-check`, `net-check`, `test-gate`) |
| SonarQube virtual host does not forward to the API; platform does not serve the native UI; no shared cookies or credentials; no permissive CORS; Host validation | Met (§3; `net-check` ST-WEB-09, ST-SQ-07; unit tests) |
| H-27 and H-29 in Chromium and Firefox | Met: Edge 158 and Firefox 161, 26/26 (§7) |
| 3.1 Retries, registry, reconciliation, explicit discard failure, no access to pending projects, sweep spares live analyses; unavailability, recovery, restart, expiry validated; no database | Met (§4.1, §6.2) |
| 3.2 Gateway closed only when confirmed; races handled; nothing suppressed; fail closed; negative and concurrency tests | Met (unit ST-NET-13; integration ST-NET-10, §6.4) |
| 3.3 Snapshot, other adapters' results, other jobs, worker, symlinks, orphans, configuration integrity; limitations documented | Met (§4.3, §6.1). ADR-029 awaits approval. |
| 3.4 Wipe confirmed and retried; new analyses blocked by a residual; no unproven discard; negative tests | Met (unit ST-DATA-08; integration residual 0) |
| Consolidated run on the final code: check, up-test, test-int, harden, net, swap, gate, browser, regressions | Met: 10/10 steps, one build, unchanged fingerprint (§5) |
| Coverage ≥ 90 % on egress, analyses and sandbox; ≥ 80 % elsewhere | Met: 95 / 93 / 98; totals 90 / 95 |
| No Phase 03 work, no real scanners, repositories or credentials, no Windows/WSL2 change, no foreign container touched, five containers, no database, no added privilege, no commit | Met |

## 12. GO/NO-GO for Phase 03 (review item 11)

**Decision: GO for Phase 03.** Phase 03 still needs the owner's explicit gate approval. Phase 03 was not
started, and the integration of the real scanners waits for that approval.

**Basis:**
- Review items 1–4 are implemented. Every step of the consolidated run on the final code passes: 10/10 steps, one
  build, code fingerprint `ebb5bd8a7b33ec05` unchanged.
- **ADR-028 option C works in real browsers.** H-27 and H-29 are confirmed in Chromium (Edge 158) and Firefox 161, so
  option B is not needed.
- **Cleanups are confirmed, not assumed.** SonarQube unavailability, recovery, expiry, the retention boundary and a
  backend restart behave as specified against a real SonarQube. The workspace and gateway closures fail closed.
- **Tools are isolated from each other and from the worker** by Landlock ABI 7. Every remaining gap is documented
  (§4.3, §10).
- Coverage floors and resource targets are met. No constraint of review item 5 was broken.

**Part of the owner's gate decision:**
1. **ADR-029 (Landlock), Proposed.** Approving it makes the review item 3.3 control an approved decision. Rejecting it
   reopens 3.3. In that case the recommendation becomes **NO-GO for analysing untrusted repositories**, because same-UID
   tools would again be able to interfere with each other.
2. **H-30** stays a hypothesis for hosts other than Docker Desktop. It is verified in Phase 08, and the scanner
   reports its ABI at start.

**Carried into Phase 03 (not blocking):**
- the H-24 resource measurement with real tools and a 1 GiB snapshot;
- the safe extractor (uploads fail closed until then);
- project links through `Settings.sonar_project_url`;
- RR-3 (SonarQube remanence) once real analysis data exists.

---

## Appendix A — Phase 02 baseline (2026-12-07)

The baseline implementation that the final review builds on. Where the final review changed a behaviour, the change
is noted here and described in §3–§4.

### A.1 Phase 01 corrections

| # | Correction | Mechanism | Tests |
|---|---|---|---|
| 1.1 | Fail-closed SonarQube startup | The backend owns the bootstrap. nginx serves SonarQube only through an `auth_request` to the backend's gate (`/internal/sonar-gate`: 204 open, 403 closed, backend down → 503). The gate opens only after a verified bootstrap on the running instance: default password replaced and rejected, anonymous write refused, telemetry off. It is re-verified every 300 s and on every instance change. Since the review, it also stays closed while a cleanup is pending (§4.1). | `test-gate`: six scenarios on a fresh installation, with a once-per-second invariant: never a published 200 while `admin:admin` is valid. |
| 1.2 | Worker secret isolation | The scanner holds only the secret's SHA-256 verifier (`worker_secret_sha256`). There is no `env_file`; the obsolete `scanner.env` was deleted. The worker API also requires the backend's network identity (ADR-027). | Probes from a tool process and from `docker exec`: the secret is found nowhere, and the worker API refuses the tool. |
| 1.3 | Backend API isolation (F-03/T-25, ST-NET-11) | `PeerGuardMiddleware` admits `/api/*` and `/internal/sonar-gate` only from the frontend's address, resolved through Docker DNS, and `/livez` only from loopback. No header takes part in the decision. nginx listens only on its `public` address. | Forged-header requests from the scanner and SonarQube → 403 |
| 1.4 | SonarQube trust boundary | Same-origin interim mitigations in the baseline. **Replaced by ADR-028 option C in the final review (§3).** | `net-check`, `test-browser` |
| 1.5 | `DSP_PUBLIC_PORT` | Default 3000 (digits only, 1–65535). It drives the Compose publish, the nginx host map and redirect, the backend's hosts and origins, and the OAuth redirect URIs. | 3100 (main stack), 3101 (`test-gate` S1b) |

The `test-gate` scenarios:
- S1: plain `docker compose up -d` on empty volumes;
- S1b: port override;
- S2: SonarQube restart;
- S3: backend restart;
- S4: admin password drifted;
- S5: every container killed and started, as a Docker restart simulation;
- S6: bootstrap interrupted when SonarQube first reports UP.

A real Docker Desktop restart was not performed: it would stop other projects' containers.

### A.2 Phase 02 scope

| Area | Implementation |
|---|---|
| Contracts | `shared/dsp_common/contracts.py` (Pydantic v2, contract v1), `netid.py`. Ten JSON Schemas in `shared/schemas/`, with a drift test. |
| Worker API | Pure-ASGI guard: peer, bearer and body limits. Jobs: create, scan, status, cancel, results, purge, purge-all. Uploads: PUT, DELETE. Adapters and health. Startup sweep, maintenance loop, purge-all at shutdown. |
| Workspace Manager | Per-job tmpfs tree, path validation, capacity accounting (quota 1 GiB), confirmed wipe before the terminal phase (§4.4), startup wipe |
| Adapters | `ScannerAdapter` protocol, `AdapterRegistry`, `FakeAdapter`, registered only in test mode. Scenarios: succeed, findings, limited, fail, invalid-output, timeout, slow, not-applicable, orphan, output-flood, memory-hog, egress-attempt, secret-probe. Added by the review: isolation-probe, symlink-output, orphan-hang. |
| Executor | `Executor` interface and `SequentialExecutor`: per-tool status, findings cap, deadlines, cancel, snapshot guard |
| Subprocess runner | argv only (`shell=False`), Landlock launcher (§4.3), new session and process group, rlimits (AS, FSIZE, NOFILE, NPROC, CORE=0), timeouts with SIGTERM→SIGKILL of the group, orphan reaping (subreaper), scrubbed environment, `cwd` outside the source, output caps |
| Backend state machine | QUEUED → ACQUIRING → SCANNING → FINALIZING → COMPLETED/PARTIAL/FAILED/CANCELLED. One active analysis. Polls the scanner; an instance change → `SCANNER_RESTARTED`. |
| Classification | `classification.py` (ADR-023), with the limitation notice on every result |
| SSE | `/api/analyses/{id}/events`: snapshot first, events on change, 15 s keep-alive, at most 8 subscribers |
| Retention | `terminal + 3600 s`, Discard (409 while active; 204/202/410 since the review, §4.1), startup reconciliation with `purge-all` before `ready` |
| Upload path | Streaming multipart parser: one `file` part, exact 200 MiB cap. Chunked PUT to the scanner's tmpfs, where the cap is applied again. Single-use `upload_id` (TTL 900 s). Acquisition of an upload fails with `EXTRACTOR_NOT_AVAILABLE` until Phase 03. |
| Limits | API rate limits. Body limits: nginx 1 MiB, uploads 201 MiB. Worker per-route limits. Findings and result caps. |
| Egress gateway (ADR-021) | `asyncio` and the standard library only. `CONNECT` only, scanner only, window token. Port 443 only, LDH host names. The gateway resolves DNS itself and accepts only public addresses, then pins the validated address. Per-tunnel byte caps, 8 tunnels per window, 16 connections. Since the review, confirmed closure (§4.2). |

### A.3 Internal authorization (ADR-027)

| Listener | Accepts |
|---|---|
| backend `/api/*`, `/internal/sonar-gate` | the frontend's address |
| backend `/livez` | loopback |
| backend `:3128` (egress gateway) | the scanner's address, inside a window, with `Basic dsp:<window token>` |
| scanner `:8080` (all but `/livez`) | the backend's address plus the bearer (checked against the verifier) |
| nginx `:8080` | connections to its `public` address only |

### A.4 Browser API

Served through nginx, on the platform origin, to the frontend peer only. The ADR-024 guards apply.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/health`, `/api/config`, `/api/status`, `/api/scanners` | `config`: public origin, `sonarqube_url`, OAuth redirect URIs, retention, test mode. `status`: readiness, gate, cleanup counts. |
| POST | `/api/analyses` | 202 `AnalysisView`. 409 `ANALYSIS_ACTIVE`, 400 validation codes, 429. The `egress_probe` and `sonar_probe` fields are accepted in test mode only. |
| GET | `/api/analyses`, `/api/analyses/{id}`, `/api/analyses/{id}/results` | 410 `ANALYSIS_DISCARDED` while a discard's cleanup is pending |
| GET | `/api/analyses/{id}/events` | SSE |
| POST | `/api/analyses/{id}/cancel`, `/api/analyses/{id}/discard` | discard: 204 confirmed, 202 `PENDING`/`FAILED`, 409 while active |
| POST | `/api/uploads` | multipart, 201 `UploadAccepted` |
| GET | `/api/test/egress` | test mode only: gateway snapshot |
