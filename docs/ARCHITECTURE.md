# Architecture

> Status: **Phase 05 revision (2026-12-09)**. Implemented so far:
> - **Phase 01** (Docker foundation): containers, networks, storage, hardening (§3).
> - **Phase 02** (scan engine, on branch `feat/phase-02-scan-engine`):
>   - worker API, workspaces, sandbox runner, sequential executor, registry and fake adapters;
>   - backend state machine, classification, SSE, retention and purge;
>   - egress gateway; upload streaming;
>   - network identity (ADR-027) and the fail-closed SonarQube gate.
> - **Phase 03** (scanner integration): the five real tools under Landlock, normalization, dedup, masking, coverage
>   report, Trivy DB maintenance window.
> - **Phase 04** (source providers): browser sessions, GitHub App and Microsoft Entra (MSAL) sign-in with a
>   read-only allowlisted client, Git URL clone through the acquisition window, safe ZIP extractor, read-only local
>   directories (§4.4, §10, ADR-033).
> - **Phase 05** (reporting engine, on branch `feat/phase-05-reporting-engine`): result queries, report contract v1
>   with its JSON Schema, JSON/HTML/PDF exports streamed on demand, PDF in a confined child process (§4.1, §5.5,
>   ADR-035).
>
> The UI is not implemented yet (Phase 06). Reports: [Phase 01](reviews/PHASE-01-IMPLEMENTATION-REPORT.md),
> [Phase 02](reviews/PHASE-02-IMPLEMENTATION-REPORT.md), [Phase 03](reviews/PHASE-03-IMPLEMENTATION-REPORT.md),
> [Phase 04](reviews/PHASE-04-IMPLEMENTATION-REPORT.md), [Phase 05](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).
> Every control is **designed, not validated**. Statements are marked **[Confirmed]** when backed by official
> documentation (see §14) or **[Hypothesis H-xx]** when they must be proven during implementation (register in
> [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) §"Hypotheses register").

## 1. Purpose and scope

The DevSecOps Platform is a private, self-hosted, Docker-first web application. It runs security and code-quality
analyses **on demand** against one source tree at a time and consolidates the results of several independent tools
into one interface. It keeps **no permanent history**: an analysis and everything derived from it lives for at most
60 minutes after it reaches a terminal state, or until the user discards it.

Target environments: local workstation (Windows + Docker Desktop/WSL2, or Linux), Linux VPS, Microsoft Azure (Linux
VM). The UI is always served on `http://127.0.0.1:3000` on the machine running it. Remote use goes through an SSH tunnel
(ADR-015).

## 2. Architectural principles

| Principle | Consequence |
|---|---|
| Secure by design | Untrusted content (repositories, archives, tool output) is handled only in the `scanner` container. That container has **no direct network path to the internet**. |
| Ephemeral by default | No application database. Platform state lives in process memory. Source code and raw tool output live in **tmpfs** (RAM). Everything is wiped on discard, expiry, cancellation, failure and restart. |
| Least privilege | Non-root containers, `cap_drop: [ALL]`, `no-new-privileges`, no swap access for data-bearing containers, no Docker socket, segmented internal networks. |
| Default-deny egress | Outbound connections leave the stack only through the backend's **egress gateway**, which opens narrow, time-boxed windows (source acquisition, database updates). Telemetry flags are defence in depth, **not** the isolation mechanism. |
| Honest results | A result is never presented as more complete than it is. Coverage gaps are explicit and drive the `PARTIAL` classification (ADR-023). |
| Modularity | Scanners and source providers are adapter plug-ins behind stable interfaces. |
| Simplicity | Five containers, one Compose file, one analysis at a time, sequential execution, no broker/cache/orchestrator. |
| Reproducibility | Every image, tool, rule pack and dependency is pinned (version + digest/checksum). |

## 3. Container view

```
                        Host loopback only
                               │ 127.0.0.1:3000
┌──────────────────────────────▼─────────────────────────────────────┐
│ frontend  (nginx, non-root, static React SPA) — two origins:       │
│  Host 127.0.0.1|localhost:<port>  (platform)                       │
│   /            → SPA assets                                        │
│   /api/*       → backend:8000                                      │
│   /sonarqube*  → 302 http://sonar.localhost:<port>/sonarqube/      │
│  Host sonar.localhost:<port>  (SonarQube, ADR-028 option C)        │
│   /sonarqube/* → sonarqube:9000  (sonar.web.context=/sonarqube)    │
│   anything else → 404;  any other Host → 400                       │
└──────────┬───────────────────────────────────────┬─────────────────┘
           │ net: edge (internal)                  │ net: sonar-ui (internal)
┌──────────▼──────────────────────────┐            │
│ backend (Python, FastAPI, 1 worker) │──egress──► GitHub / Entra ID / Azure DevOps APIs
│ • REST + SSE API, CSRF/Host guards  │──egress──► Git hosts / Trivy DB registries
│ • provider OAuth, in-memory tokens  │            (only through the egress gateway windows)
│ • analysis lifecycle, retention     │            │
│ • dedup, masking, reports           │            │
│ • EGRESS GATEWAY (CONNECT proxy,    │            │
│   default deny, time-boxed windows) │            │
└──────────┬──────────────────────────┘            │
           │ net: core (internal)                  │
┌──────────▼──────────────────────────┐   ┌────────▼─────────────────────┐
│ scanner (custom image)              │──►│ sonarqube (Community Build)  │
│ • worker API (core only)            │   │ • no egress                  │
│ • acquisition: clone / unzip / copy │   └────────┬─────────────────────┘
│ • adapters: gitleaks, semgrep,      │            │ net: db (internal)
│   trivy, checkov, sonar-scanner     │   ┌────────▼─────────────────────┐
│ • tmpfs /workspaces (RAM)           │   │ postgres (SonarQube only)    │
│ • NO direct internet, NO ext. DNS   │   └──────────────────────────────┘
└─────────────────────────────────────┘
```

### 3.1 Responsibilities

| Container | Responsibility | Must never |
|---|---|---|
| `frontend` | Serve the SPA. The only published port (`127.0.0.1:3000`). Two virtual hosts on that port: the platform (SPA, `/api`) and SonarQube's own origin `sonar.localhost` (`/sonarqube`, ADR-028). Security headers. Host allowlist. Upload size cap. | Hold secrets. Reach the internet. |
| `backend` | Public API for the SPA. Provider OAuth flows and the in-memory session/token store. Analysis lifecycle (state machine, single-slot lock, retention, purge, startup sweep). SonarQube administration via its Web API. Normalization post-processing, dedup, masking, report rendering. **Egress gateway** (ADR-021). | Parse or extract untrusted archives/repositories. Run analysis tools. Persist anything to disk. |
| `scanner` | Worker API (core network only, shared-secret authenticated). Source acquisition into tmpfs. Running tool adapters sequentially with limits. Parsing tool output into normalized findings. Workspace wipe. | Have a direct route to the internet. Hold long-lived user tokens. Execute repository code. |
| `sonarqube` | SonarQube Community Build: receive scanner reports, compute issues/hotspots/measures, serve the native UI (read-only for anonymous users, public `dsp-*` projects only). | Reach the internet. Be published on a host port. |
| `postgres` | SonarQube's database only. | Be reachable by anything except `sonarqube`. |

### 3.2 Networks

| Network | `internal` | Members | Purpose |
|---|---|---|---|
| `edge` | yes | frontend, backend | SPA → API. |
| `sonar-ui` | yes | frontend, sonarqube | `/sonarqube` reverse proxy. |
| `core` | yes | backend, scanner, sonarqube | Worker API. Scanner → egress gateway. Scanner → SonarQube (report upload). Backend → SonarQube Web API. |
| `db` | yes | sonarqube, postgres | JDBC only. |
| `egress` | **no** | backend | Backend's outbound HTTPS (provider APIs and gateway tunnels). |
| `public` | **no** (`enable_ip_masquerade=false`) | frontend | Port publishing only (`127.0.0.1:${DSP_PUBLIC_PORT:-3000}`). **ADR-025, Approved**: Docker cannot publish a port from a container attached only to internal networks (verified in Phase 01). nginx listens **only** on this network's address (ADR-027), so SonarQube (`sonar-ui`) and the backend (`edge`) cannot connect to it. |

**[Confirmed]** `internal: true` creates an externally isolated network. **[Confirmed]** Since Docker Engine 26.0.0,
DNS requests from a container connected only to internal networks are not forwarded to external DNS servers
(CVE-2024-29018). The scanner is attached **only** to `core`, so it has neither an IP route nor external DNS
resolution. **Requirement:** Docker Engine ≥ 26.0 (or a Docker Desktop release bundling it).
**[Verified on Docker Desktop 29.7.2/WSL2, Phase 01, H-04]** The same behaviour holds on Docker Desktop/WSL2: the
scanner, SonarQube and PostgreSQL get neither a route nor external DNS (`make net-check`). On Docker Desktop the
`public` network does give the frontend an outbound route (T-26, H-26).

### 3.3 Storage

| Storage | Type | Mounted in | Contents | Lifecycle |
|---|---|---|---|---|
| `/workspaces` | **tmpfs** (initial `size=1280m`, tuned by benchmark; `memswap_limit == mem_limit`) | scanner | Per-analysis `src/`, intake archive, raw tool outputs, scanner work dirs | Deleted on discard/expiry/cancel/failure. Gone on any scanner restart. |
| `/tmp` | tmpfs (small) | frontend, backend, scanner | Runtime temp | Container lifetime |
| `tool_cache` | named volume (disk) | scanner | Trivy vulnerability DB and Java DB. **No user data.** | Until the next controlled update |
| `sonarqube_data`, `sonarqube_extensions`, `postgres_data` (SonarQube file logs go to tmpfs via `SONAR_PATH_LOGS`; SonarQube's temp directory, `SONAR_PATH_TEMP`, is inside `sonarqube_data` because the exploded plugins need ~300 MiB per process) | named volumes (disk) | sonarqube, postgres | SonarQube configuration and state, incl. the **source code of the current analysis project** until the project is deleted | Configuration persists. Analysis projects are deleted **logically** (§8.3). Residual persistence on disk is documented in SECURITY §9 (RR-3). |
| Local-directory sources | read-only bind mounts | scanner | Operator-allowlisted host directories | Host-owned |

There is **no shared volume between backend and scanner**. tmpfs cannot be shared between containers **[Confirmed]**,
and sharing is not needed: ZIP uploads are streamed by the backend straight into the scanner's worker API (§5.2).

**[Confirmed]** tmpfs usage counts against the container's memory limit. **[Confirmed]** tmpfs data may be written to
swap. When `--memory-swap` equals `--memory`, the container has no access to swap. The scanner and the backend, which
hold user data in tmpfs or memory, **must** set `memswap_limit == mem_limit`. The other services set it too by default.
**[Verified on Docker Desktop/WSL2, Phase 01, H-03]**
This prevents tmpfs pages from being swapped (`make swap-check`, ST-DATA-03). Native Linux still to be checked
(Phase 08).

## 4. Component view

### 4.1 Backend modules

```
backend/app/
  api/          # routers: analyses, uploads, scanners, config/status, maintenance, health; session, providers (+ OAuth
                #   callbacks), local sources; reports (queries, report schema, exports, ADR-035)
  core/         # config, redacting logger, request guards (Host, Origin, Sec-Fetch-Site, custom header, content type)
  sessions/     # in-memory session store (opaque cookie → provider credentials), TTL
  providers/    # SourceProvider adapters: github, azure_devops, git_url, local_dir, zip_upload
  analyses/     # state machine, classification, single-slot lock, retention scheduler, scanner client, startup sweep
  egress/       # egress gateway: CONNECT proxy, window policy, SSRF/IP checks, accounting
  findings/     # normalized model, fingerprints, dedup, severity mapping, masking
  coverage/     # coverage report assembly from adapter coverage declarations (ADR-023)
  reporting/    # queries, report v1 snapshot, Jinja2 HTML; PDF in a child process per export (ADR-035 item 5):
                #   entry point pdf_child (started through choom and prlimit, confines itself again), renderer
                #   pdf_worker (deny-all URL fetcher), spawn and kill in pdf.py
  sonar/        # SonarQube Web API client: bootstrap, project/token lifecycle, issues/hotspots/measures
```

### 4.2 Scanner modules

```
scanner/engine/
  worker_api/   # jobs (create, scan, status, cancel, results, purge, purge-all), uploads, adapters, health
                #   guard: backend peer + bearer verifier (ADR-027); /livez loopback only
  acquisition/  # hardened git clone via gateway, safe ZIP extraction, local-dir snapshot copy
  inventory/    # language/ecosystem/IaC detection used for applicability and coverage
  executor/     # Executor interface; SequentialExecutor (MVP)
  adapters/     # gitleaks, semgrep, trivy, checkov, sonarqube
  sandbox/      # subprocess runner: argv-only, process groups, rlimits, timeouts, env allowlist;
                #   confine.py: Landlock launcher per tool (ADR-029); snapshot.py: snapshot metadata guard
  normalize/    # per-tool parsers → normalized Finding
```

### 4.3 Scanner adapter contract

```python
class ScannerAdapter(Protocol):
    id: str; display_name: str; version: str
    categories: set[Category]                      # SAST, SCA, SECRETS, IAC, QUALITY

    def applicability(self, inv: Inventory) -> Applicability          # APPLICABLE | NOT_APPLICABLE (+reason)
    def coverage_plan(self, inv: Inventory) -> list[CoverageEntry]     # per language/ecosystem: FULL | REDUCED | UNAVAILABLE (+reason)
    def build_command(self, ctx: WorkspaceContext) -> Command          # argv, env allowlist, platform cwd, limits
    async def run(self, ctx, progress, cancel) -> RawResult
    def parse(self, raw: RawResult) -> ParsedResult                    # findings + validity + runtime coverage notes
    def cleanup(self, ctx) -> None
```

An adapter is **applicable** when the inventory contains content inside its declared domain (see
[COVERAGE-MATRIX.md](COVERAGE-MATRIX.md)), **including content it cannot fully analyse**. Example: a C#-only
repository makes the SonarQube adapter applicable, with coverage `UNAVAILABLE` for C#. Its outcome is then `LIMITED`,
so the analysis cannot be `COMPLETED`.

`Executor.run(plan)` receives the ordered adapters. The MVP `SequentialExecutor` runs one at a time. Adapters write only
under `out/<adapter_id>/`, so a future parallel executor needs no adapter changes.

### 4.4 Source provider contract

```python
class SourceProvider(Protocol):
    id: str; requires_auth: bool
    async def browse(self, session, path) -> Listing          # orgs/projects/repos/branches (backend, read-only APIs)
    def acquisition_spec(self, session, selection) -> AcquisitionSpec
```

`AcquisitionSpec` is one of the following:

- `git(url, ref, depth, credential?)`
- `zip(upload_stream)`
- `local(alias, relative_path)`

The scanner turns it into the workspace snapshot `src/`. From then on all sources are identical to the engine.

*Implemented (Phase 04, ADR-033):* the backend's `ProviderService` (`backend/app/providers/`) holds the per-session
tokens, lists through the read-only allowlisted client (GitHub: installations → repositories → branches; Azure
DevOps: organizations → repositories → branches), and **resolves** every provider source into a `git` source before
the job exists: `https://github.com/<owner>/<repo>.git` or
`https://dev.azure.com/<org>/<project>/_git/<repository>`, re-validated against `DSP_EGRESS_GIT_HOSTS`, with the
session's token as the temporary clone credential (GitHub `x-access-token` Basic, Entra bearer, PAT Basic). The
scanner never sees a provider kind and never calls a provider API. `local` sources list their aliases from the scanner
(`GET /local-sources`); `upload` sources are bound to the uploading session.

## 5. Analysis lifecycle

### 5.1 States (canonical — ADR-023)

**Analysis states:**

| Kind | State | Meaning |
|---|---|---|
| Active | `QUEUED` | Accepted and waiting for the scanner. |
| Active | `ACQUIRING` | Fetching the source into the workspace. The egress window is open only when the source requires it. |
| Active | `SCANNING` | Adapters running. Egress closed. |
| Active | `FINALIZING` | Collecting SonarQube results, dedup, masking, classification. |
| Terminal | `COMPLETED` | **All selected and applicable scanners finished `SUCCEEDED`** (full coverage, valid results). |
| Terminal | `PARTIAL` | **At least one applicable scanner produced valid results** (`SUCCEEDED` or `LIMITED`), **and** at least one applicable scanner is `FAILED`, `TIMED_OUT` or `LIMITED`. |
| Terminal | `FAILED` | Acquisition failed, **or** no applicable scanner produced valid results, **or** no selected scanner was applicable, **or** results could not be finalized. |
| Terminal | `CANCELLED` | Stopped by the user (any results gathered so far stay viewable, labelled `CANCELLED`). |

**Scanner (tool) statuses:**

| Status | Meaning | Affects classification |
|---|---|---|
| `NOT_SELECTED` | User deselected it. | No |
| `NOT_APPLICABLE` | No content in the tool's domain (e.g. no IaC for Checkov). | No |
| `PENDING` / `RUNNING` | Transient. | — |
| `SUCCEEDED` | Ran, produced valid (parseable) results, and full coverage for all content in its domain. | — |
| `LIMITED` | Ran and produced valid results, **but** coverage is reduced or unavailable for some content in its domain (e.g. Java excluded from SonarQube, `package.json` without a lockfile for Trivy). | → `PARTIAL` |
| `FAILED` | Crashed, invalid/missing output, or a dependency (e.g. SonarQube) was unavailable. | → `PARTIAL`/`FAILED` |
| `TIMED_OUT` | Per-tool or global timeout reached. | → `PARTIAL`/`FAILED` |
| `CANCELLED` | Not run or stopped because the user cancelled. | → `CANCELLED` |

**Findings never affect status.** A tool that reports vulnerabilities is `SUCCEEDED` (or `LIMITED`). Adapters normalize
"findings found" exit codes so that only operational failures map to `FAILED` (ADR-023).

Classification (implemented once, in `analyses/classification.py`):

```
if user_cancelled:                          CANCELLED
elif acquisition_failed or finalize_failed: FAILED
else:
    A  = [t for t in tools if t.status not in (NOT_SELECTED, NOT_APPLICABLE)]
    ok = [t for t in A if t.status in (SUCCEEDED, LIMITED)]
    if not A or not ok:                     FAILED
    elif all(t.status == SUCCEEDED for t in A): COMPLETED
    else:                                   PARTIAL
```

**Retention state** is tracked separately from classification: `RETAINED` (countdown running) → `PURGING` → removed.

### 5.2 Sequence (happy path)

1. SPA → `POST /api/analyses` (JSON) with a source selection and the selected scanners. The backend checks the
   **single-slot lock** (`409` if an analysis is active). A retained result from a previous analysis does not block a
   new one.
2. For ZIP sources: the SPA first calls `POST /api/uploads` (multipart, §ADR-024). The backend streams the file
   bytes **directly** to the scanner worker (`PUT /uploads/{upload_id}`, chunked, into the scanner tmpfs), counting
   bytes and aborting above 200 MiB, and returns a single-use `upload_id` (15 min) that `POST /api/analyses`
   references. Nothing is written to backend disk. *(Phase 02: implemented up to the stored archive; extraction is
   Phase 03.)*
3. Backend → scanner `POST /jobs`. For remote git sources the backend opens an **acquisition egress window**
   for exactly the validated `host:443` and passes a one-shot credential in the request body.
4. Scanner acquires into `/workspaces/{id}/src` through the gateway (`http.proxy`), then reports `ACQUIRED`. The backend
   **closes the window**, which terminates every open tunnel, and starts scanning (`POST /jobs/{id}/scan`) only when the
   gateway reports no window and zero tunnels (RR-1). The scanner drops the credential. *(Phase 02: implemented with
   synthetic sources and a test-only CONNECT probe in place of git.)*
5. Inventory → applicability and coverage plan per adapter.
6. Adapters run in order: Gitleaks → Semgrep → Trivy → Checkov → SonarScanner (configurable). There is no egress
   during this phase.
7. Progress: scanner status polled by the backend (~1 s) → SPA via Server-Sent Events.
8. FINALIZING: the backend waits for the SonarQube Compute Engine task, fetches issues/hotspots/measures, merges, dedups,
   masks, assembles the coverage report and classifies. The report's `limitations` lists tool failures, every
   non-`FULL` row, gaps, ignored repository configuration, a stale vulnerability DB, and the edition limitations of
   each tool that ran (COVERAGE-MATRIX §1; they never change a status). *(Phase 03: implemented.)*
9. Terminal state → retention countdown (60 min). The UI shows the countdown and **Discard Analysis**.
10. Expiry/discard → purge (§5.5).

### 5.3 Cancellation

The backend calls scanner `POST /jobs/{id}/cancel`. The scanner sends SIGTERM to the running tool's process group, then
SIGKILL after 5 s. Pending SonarQube CE tasks are cancelled via the Web API ([H-09]). Any open egress window is closed.
Remaining tools become `CANCELLED`. The analysis ends `CANCELLED`, and its workspace is wiped **immediately**: only the
already-normalized partial results are kept for the retention window. Discard removes them at once.

### 5.4 Failure isolation

A tool failure marks only that tool. The pipeline continues. If SonarQube is unreachable, the SonarQube adapter fails,
while the other tools keep running. Acquisition failure ends the analysis `FAILED` and wipes the workspace immediately.

### 5.5 Purge, restart and recovery

Purge is idempotent and ordered:

1. Set `PURGING` and block exports: every export in progress is cancelled (its PDF child is killed, its transfer
   aborted) and new ones get `410` (ADR-035 item 7).
2. Drop the results from memory; the analysis now answers `410 ANALYSIS_DISCARDED` (never its data) until every
   cleanup below is confirmed, then 404.
3. Register the SonarQube cleanup in the gate's in-memory registry (the gate closes), revoke the analysis token,
   delete the project and **confirm** with a search that neither remains.
4. Call the scanner's `/jobs/{id}/purge`. The scanner deletes the workspace and **confirms** it is gone (`lexists`),
   retrying; otherwise it answers 500 and keeps refusing new jobs while the residual exists.
5. A discard answers `204` only when both are confirmed; otherwise `202 {"cleanup": "PENDING"|"FAILED", "pending":
   [...]}`. `/api/status` reports `cleanup.pending/failed`.

Failed steps are retried with backoff (SonarQube 2, 5, 10, 30, 60 s; `FAILED` after 8 attempts, still retried;
scanner purge `FAILED` after 8). When SonarQube is (re)verified, a reconciliation sweep deletes every `dsp-*`
project and token that does not belong to a live analysis (active or within retention) before the gate opens; a
failed sweep keeps the gate closed. No database: the registry lives in the backend's memory and a backend restart
falls back to that sweep.

| Event | Effect |
|---|---|
| Scanner restart | tmpfs is gone. The workspace disappears automatically. |
| Backend restart | All sessions, tokens and results are lost (by design). The startup sweep calls scanner `/purge-all`; the gate's first verification sweeps every `dsp-*` SonarQube project and platform token (none is live) before SonarQube is served. |
| SonarQube/PostgreSQL restart | Configuration persists (volumes). The SonarQube origin is closed (503) until the backend has re-verified the bootstrap for the running instance (fail-closed gate, Phase 02). When SonarQube is verified again, the backend's sweep removes every `dsp-*` project and platform token that is not owned by a live analysis, and retries pending cleanups. |
| Host reboot | All tmpfs is gone. The sweep runs at startup. |

## 6. Data model (normalized finding)

| Field | Notes |
|---|---|
| `id`, `fingerprint` | Fingerprint = SHA-256(category, kind, tool, tool rule, workspace path, start line, package). *(Phase 03, ADR-032: no snippet is stored, so none is hashed; cross-tool duplicates merge only by correlation.)* |
| `sources[]` | Every originating `{tool, tool_rule_id, tool_version}` (deduplicated findings keep all origins). |
| `category`, `severity` | `SAST/SCA/SECRETS/IAC/QUALITY`; `critical/high/medium/low/info` via versioned per-tool mapping tables. |
| `title`, `description`, `remediation`, `references[]` | Untrusted text, always escaped. Only `https:` links are rendered. |
| `kind` | *(Phase 03)* `VULNERABILITY`, `SECURITY_HOTSPOT`, `BUG`, `CODE_SMELL`, `SECRET`, `MISCONFIGURATION`, `VULNERABLE_DEPENDENCY`, `LICENSE` — kept distinct (ADR-032). |
| `location` | Workspace-relative POSIX path and lines. *(Phase 03: no snippet is stored at all.)* |
| `cwe[]`, `cve[]`, `package` | Used for correlation and SCA display. |
| `suppressed_in_source` | Inline suppression detected (`nosemgrep`, `#checkov:skip`, `gitleaks:allow`, `NOSONAR`). |

Dedup is two-pass: exact fingerprint, then correlation on the same file and line with a shared CWE/CVE/secret type.
The consolidated view shows deduplicated findings. The per-tool view shows the raw normalized list per tool.

## 7. Tool integration

| Tool | Invocation (indicative — exact flags verified in Phase 03) | Notes |
|---|---|---|
| Gitleaks | `gitleaks dir <src>` (or `git` mode with ≤ 500 commits when history scan is enabled), explicit `--config`, `--redact`, JSON report, findings exit code neutralized | Never loads a repository `.gitleaks.toml` (ADR-018). |
| Semgrep CE | `semgrep scan --config /opt/rules/<pinned> --metrics off --json` | Rules vendored at image build (Semgrep Rules License: internal use). Intra-file analysis in CE. |
| Trivy | `trivy fs --scanners vuln --skip-db-update --skip-java-db-update --offline-scan --disable-telemetry --skip-version-check --format json` | License scanner off by default (Q-06), opt-in per analysis. Secret/misconfig scanners off (covered by Gitleaks/Checkov). DB refreshed only through a maintenance egress window. |
| Checkov | `checkov -d <src> --output json --framework <IaC list> --soft-fail`. External module download disabled explicitly. No API key. | **helm and kustomize binaries are not installed**: those frameworks are reported `UNAVAILABLE` (they render templates and fetch remote dependencies by default). |
| SonarScanner CLI | `sonar-scanner` with CLI overrides: `sonar.host.url`, `sonar.projectKey=dsp-<id>`, `project.settings=<platform file>`, `sonar.working.directory`, `sonar.exclusions` (platform list **plus `**/*.java`** — ADR-023), token via `SONAR_TOKEN` env (project analysis token) | **No `sonar.java.binaries` workaround.** Java, C#, VB.NET are reported as coverage gaps (COVERAGE-MATRIX.md). |

All tools run with `cwd` in a platform-owned directory, never inside the repository (ADR-018), and only during the
`SCANNING` phase, which has no egress.

## 8. SonarQube Community Build specifics

### 8.1 Projects and tokens
- One **ephemeral project** `dsp-<analysisId>` per analysis (branch analysis is not in Community Build; the selected
  branch is analysed as the project's main branch).
- Project created via Web API with visibility **public** (required for the anonymous read-only access of Q-01, §8.2).
- A **project analysis token** (scoped to that project) is generated per analysis by the backend and revoked at purge
  **[Confirmed: token type exists]**. Exact endpoints are **[H-09]**. *(Phase 03, ADR-032: the token is created right
  before `SCANNING`, reaches SonarScanner only through its environment, and is revoked as soon as the scan ends; the
  purge confirms its absence.)*
- The SonarQube admin credential is a Compose secret, used only by the backend.

### 8.2 Native UI access (Q-01, approved; ADR-008)
- `sonar.forceAuthentication=false`. Anonymous users can browse **public** projects **[Confirmed]**. This is an
  instance setting, not a system property: the bootstrap sets it through the settings Web API **[H-09]**.
- Since Community Build 26.10 the "Anyone" group no longer exists. Anonymous users **cannot run analyses**, because
  Execute Analysis can no longer be granted to them **[Confirmed]**. Administration requires an authenticated admin.
- With forced authentication disabled, a documented list of Web API endpoints is reachable anonymously (e.g.
  `api/users/search`, `api/plugins/installed`, `api/qualityprofiles/backup`, `api/system/status`) **[Confirmed]**.
  These expose instance metadata, not other data. They are acceptable because SonarQube is reachable only from
  inside the trust boundary (loopback via the frontend proxy, or the SSH tunnel). The instance only ever contains the
  current `dsp-*` project.
- "Public" in SonarQube means *visible to anyone who can reach this instance*. It never means internet-public.
- *(Phase 02)* The bootstrap is run and re-verified by the backend (on SonarQube start, instance change and every 5 min).
  nginx serves SonarQube only while the backend's gate is open (`auth_request` → `/internal/sonar-gate`), so the
  default admin password is never reachable through the published port, even on a direct `docker compose up`. The
  proxy is read-only and credential-free (GET/HEAD; login, account and admin paths not served; `Authorization`,
  `Cookie` and `Set-Cookie` removed).
- *(Phase 02 final review, ADR-028 option C)* The native UI has its own origin,
  `http://sonar.localhost:<port>/sonarqube/`, on the same published port. The platform origin redirects
  `/sonarqube*` there and never proxies SonarQube; the SonarQube origin never serves the platform API. The SPA reads
  the URL from `/api/config` (`sonarqube_url`); project links use `dashboard?id=dsp-<id>` on that origin.

### 8.3 Data handling
- SonarScanner uploads the analysed **source code** into SonarQube. It is stored in PostgreSQL and indexed in
  Elasticsearch until the project is deleted. The SonarQube UI shows it **unmasked**.
- SonarQube and PostgreSQL use **conventional named volumes**, which preserve their configuration (owner decision P-02,
  ADR-022). Temporary projects are deleted **logically** through the Web API at purge and by the sweep. Residual
  persistence on disk is **not** prevented: PostgreSQL dead tuples, free pages and WAL, Elasticsearch segments, and
  filesystem/SSD remanence (SECURITY §9, RR-3).

### 8.4 Other constraints
- Kernel: host `vm.max_map_count ≥ 524288`, `fs.file-max ≥ 131072`, ≥ 131072 file descriptors, ≥ 8192 threads
  **[Confirmed]**. WSL2 persistence method: **[H-07]**.
- PostgreSQL 15–18 supported from Community Build 26.8 **[Confirmed]**. Plan: PostgreSQL 17.
- `sonar.web.context=/sonarqube` (env `SONAR_WEB_CONTEXT`, must start with `/`) is a documented system property
  **[Confirmed]**. Correct behaviour behind the nginx proxy is verified in Phase 01 **[H-01]**. The approved fallback
  is `127.0.0.1:3001` (ADR-012).
- Telemetry off (`SONAR_TELEMETRY_ENABLE=false`), Marketplace update checks off (`SONAR_UPDATECENTER_ACTIVATE=false`)
  **[Confirmed properties]**, **and** no egress network.
- JVM heaps are tuned through `SONAR_WEB_JAVAOPTS`, `SONAR_CE_JAVAOPTS` and `SONAR_SEARCH_JAVAOPTS` **[Confirmed
  properties]** to meet the resource targets (§12).

## 9. Egress model (ADR-021)

| Phase | Scanner egress | Backend gateway policy |
|---|---|---|
| Idle | none | closed |
| `ACQUIRING` (git sources) | via gateway only | CONNECT allowed **only** to the validated `host:443` of this analysis, which must also be on the **operator allowlist** `DSP_EGRESS_GIT_HOSTS` (default `github.com`, `dev.azure.com`; other Git hosts such as `gitlab.com` must be added explicitly). The connection goes to the host's pinned public IP, for ≤ 10 min or until the scanner reports acquisition done. |
| `ACQUIRING` (ZIP, local) | none | closed |
| `SCANNING`, `FINALIZING` | none | closed |
| Maintenance "Update vulnerability databases" (only when no analysis is active) | via gateway only | CONNECT allowed only to the Trivy registries (`mirror.gcr.io`, `ghcr.io`, `pkg-containers.githubusercontent.com`; *Phase 03:* the fetcher uses `trivy-db:2` from `mirror.gcr.io`, then `ghcr.io`, whose blobs redirect to `pkg-containers.githubusercontent.com` **[Confirmed in Phase 03, H-06]**; the Java DB is not fetched, ADR-031) for ≤ 15 min |
| Always | scanner → `sonarqube:9000` on `core` | n/a (internal) |

**The gateway is not a generic proxy** (owner condition, P-01):
- It accepts only the `CONNECT` method. Plain HTTP forwarding, `GET http://…` and other methods are refused.
- It accepts connections only from the scanner, and only while a window is open.
- Destinations are limited to the intersection of the explicit allowlists (Git hosts, Trivy registries) and the
  current window's single target.
- It is always closed while scanners run.
- *(Phase 02 final review, 3.2)* "Closed" means **confirmed**, not "no window object": the gateway keeps every tunnel
  in a registry until its task has ended and both sockets are confirmed closed. The analysis is sealed before the
  close (a `CONNECT` still connecting is refused), `close_window` aborts every live tunnel and fails closed
  (`EGRESS_CLOSE_UNCONFIRMED`) if any cannot be confirmed within 5 s, and the analysis enters `SCANNING` only when the
  gateway is quiescent. A new window is refused while tunnels remain (`EGRESS_NOT_SETTLED`).

The gateway resolves DNS itself, rejects non-public addresses (SSRF classes in SECURITY §5.5) and connects to the IP it
validated. That pins the IP and defeats DNS rebinding. It never decrypts TLS (CONNECT tunnel). It logs only the
host, port, decision and byte counts. Git uses `http.proxy` **[H-05]**. The Trivy DB is fetched by a confined
platform fetcher through the gateway window, not by Trivy itself (ADR-032 item 7, Phase 03), so H-06 is superseded
and the build-time fallback is not needed.

The backend itself keeps direct egress for the provider APIs (GitHub, Microsoft Entra ID, Azure DevOps), using fixed base
URLs only.

## 10. Provider authentication (summary — details in ADR-009/010)

| Provider | Mechanism | Least privilege | Notes |
|---|---|---|---|
| GitHub | GitHub App, web flow + `state` + PKCE S256 **[Confirmed: supported, strongly recommended]** | Repository permissions `Contents: read`, `Metadata: read` **[Confirmed: Contents needed for clone/branches; Metadata for listing installation repos]**. The token is the intersection of app and user permissions **[Confirmed]** | Access token 8 h, refresh token 6 months, rotation on refresh **[Confirmed]**. The app must be installed on the target account/org. The callback is registered exactly as `http://127.0.0.1:3000/api/providers/github/callback` **[H-13]**. Fallback: fine-grained PAT, `Contents: read` (orgs may require approval or block such PATs **[Confirmed]**). |
| Azure DevOps | Microsoft Entra ID, Web platform, auth code + PKCE (MSAL) | App registration grants only delegated **`vso.profile`** (list organizations/accounts, profile, projects) + **`vso.code`** (repositories, refs, read code) **[Confirmed via REST scope sections]**. Token requested with `499b84ac-1321-427f-aa17-267ca6975798/.default`, so it carries only the configured permissions **[H-12]** | Redirect `http://127.0.0.1:3000/api/providers/azure-devops/callback` must be added through the **app manifest** (the portal text box rejects http loopback IPs) **[Confirmed]**. MSA-backed users are not supported natively **[Confirmed]**. Entra OAuth works for Azure DevOps Services only **[Confirmed]**. Git clone with an Entra bearer token is **[H-11]**. Fallback: PAT `Code (Read)`. |
| Git URL | HTTPS, public or private. Optional temporary credential (Q-03) | Credential used only for the clone | Never placed in the URL. |
| Local directory | Operator-allowlisted read-only bind mounts | Read-only | Path containment checks. |
| ZIP upload | Multipart upload streamed to the scanner | — | Limits per Q-05. |

The SSH tunnel model (ADR-015) keeps the browser origin `http://127.0.0.1:3000` in remote deployments too, so the same
OAuth redirect URIs work locally and remotely.

## 11. Frontend architecture

React + Vite + TypeScript (strict), Tailwind CSS, shadcn/ui, TanStack Query, React Router, react-i18next (`en`
default, `pt-BR`), Zod. Dark theme by default. `localStorage` holds only `theme` and `language`. Progress over SSE.
Strict CSP. No `dangerouslySetInnerHTML`. No third-party scripts, fonts or CDNs. The results view always shows the
classification, the per-tool status and the coverage report before the findings.

*(Phase 05)* The UI is Phase 06. Until then, results and exports are reached through the API only
(`/api/analyses/{id}/summary`, `/findings`, `/tools/{tool}`, `/export/{json|html|pdf}`, ADR-035). The exports follow
the same order: classification, notice, limitations, tool statuses and coverage before the findings (FR-COV-03).

## 12. Resource targets and initial budget (owner decision P-02 — to be validated by benchmarks)

**Targets.** These are goals to measure. No host size is a requirement until Phase 08 benchmarks confirm it.

| Target | Value |
|---|---|
| Whole stack at rest | ≤ 3 GiB RAM |
| Whole stack during an analysis (peak) | ≤ 6 GiB RAM |
| Future deployability | 4 vCPU / 8 GiB host |
| Repository snapshot (MVP) | ≤ 1 GiB |

**Initial limits.** Starting point for the Phase 01 benchmarks, adjusted from the measurements.

| Container | CPU | `mem_limit` (= `memswap_limit`) | Notes |
|---|---|---|---|
| frontend | 0.25 | 64 MiB | |
| backend | 1.0 | 512 MiB | Results in memory, PDF rendering (a child process within the same limit, ADR-035; its margin and OOM preference are measured, not validated: H-33), gateway |
| scanner | 2.0 | 2.75 GiB | Includes the `/workspaces` tmpfs (`size=1280m`); tools get the rest |
| sonarqube | 2.0 | 2.5 GiB | Web/CE/search heaps tuned via `SONAR_*_JAVAOPTS` |
| postgres | 0.5 | 512 MiB | |
| Sum of limits | | ≈ 6.3 GiB | Limits are ceilings. The measured peak must stay ≤ 6 GiB. |

Open points, benchmarked in Phase 01/03:
- **[H-24]** Tool peaks (Semgrep, SonarScanner, Checkov) fit in the scanner's remaining memory with a 1 GiB snapshot
  in tmpfs. If not, the owner decides between a lower repository cap and a higher scanner limit.
- **[H-25]** SonarQube runs stably within 2.5 GiB, and the whole stack idles at ≤ 3 GiB.

Free disk: ~10 GiB (images, Trivy DB, SonarQube volumes).

Observed on the development workstation (2026-12-07): Docker Desktop VM with ~4.7 GiB (WSL2 default of 50 % of
~9.8 GiB host RAM). That is enough for the at-rest target, but below the 6 GiB analysis target. See the final review
§12.

## 13. Deployment feasibility

| Target | Feasible | Notes / hypotheses |
|---|---|---|
| Windows 11 + Docker Desktop (WSL2 backend) | Yes, with conditions | Docker Desktop licence terms apply (ADR-016). Set `vm.max_map_count` in the Docker Desktop VM and persist it [H-07]. WSL `memory` must cover the analysis peak (target ≤ 6 GiB; the WSL default is 50 % of host RAM). WSL swap defaults to 25 % of RAM **[Confirmed]**; containers are denied swap via `memswap_limit` [H-03], and optionally WSL `swap=0`. Local-directory bind mounts from Windows paths work but are slow, and non-root readability must be checked [H-18]. Internal-network DNS behaviour [H-04]. |
| Windows 11 + Docker Engine inside a WSL2 distro | Yes | No Docker Desktop licence needed. Same kernel/memory notes. |
| Linux workstation | Yes | Reference platform. |
| Linux VPS | Yes | Same Compose file. Access only through the SSH tunnel (ADR-015). Host FDE and swap guidance (SECURITY §9). |
| Azure | Yes, on a **Linux VM** | Same as VPS. NSG: inbound SSH only (or Azure Bastion). Managed container services are not targeted: SonarQube needs host `sysctl`. Do not assign a managed identity to the VM unless needed (SSRF blast radius). |
| arm64 hosts | Best effort | [H-20]. |

## 14. Technology and licence validation

Validated on 2026-12-07 against official sources. Exact versions are pinned in Phase 01.

| Component | Licence | Private/proprietary use | Notes |
|---|---|---|---|
| React, Vite, Tailwind CSS, shadcn/ui, Radix, TanStack Query, react-i18next, Zod | MIT | Yes | |
| TypeScript | Apache-2.0 | Yes | |
| Python / FastAPI, Pydantic, Uvicorn, HTTPX / MSAL / Jinja2 / WeasyPrint | PSF / MIT-BSD / MIT / BSD-3 / BSD-3 | Yes | Single Uvicorn worker. WeasyPrint runs in a confined child process per PDF export, with a URL fetcher that refuses every URL and aborts the render (ADR-035 item 5). Its dependency Pyphen is tri-licensed GPL-2.0+/LGPL-2.1+/MPL-1.1 and used unmodified (VERSIONS.md). |
| nginx | BSD-2 | Yes | |
| PostgreSQL | PostgreSQL License | Yes | 15–18 supported by SonarQube CB ≥ 26.8. |
| SonarQube Community Build, SonarScanner CLI | LGPL-3.0 (server and scanner). The bundled language analyzers released since 2024-11-29 are under the Sonar Source-Available License v1.0 (SSALv1) *(Phase 03 update, 2026-12-08)* | Yes (unmodified, separate service). SSALv1 forbids offering a product or service with the same or substantially similar functionality as SonarQube: internal use only, like R-13 | Single branch per project. 26.10 removed the "Anyone" group. 26.11 removed the Ruby/Rust/Scala analyzers and the advanced Java/Python reliability rules. No C/C++/Obj-C/Swift. Java needs compiled classes. C#/VB.NET need SonarScanner for .NET (build). |
| Semgrep CE engine | LGPL-2.1 | Yes | Intra-file in CE (cross-file is a commercial feature). |
| Semgrep-maintained rules | Semgrep Rules License v1.0 | **Internal business use only** | Not compatible with offering the platform as a product/SaaS to third parties. |
| Trivy | Apache-2.0 | Yes | March 2026 compromise: 0.69.4–0.69.6 and `latest` tags were malicious (GHSA-69fq-xp46-6x23). Pin, verify, never `latest`. |
| Gitleaks | MIT | Yes | Upstream feature-complete, security fixes only. Successor: Betterleaks (ADR-019). |
| Checkov | Apache-2.0 | Yes | No API key. Helm/Kustomize need external binaries (not installed). |
| Docker Engine / Compose | Apache-2.0 | Yes | Engine ≥ 26.0 required (internal-network DNS fix). |
| Docker Desktop | Proprietary subscription | Free only below 250 employees **and** USD 10M revenue (or personal/education) | Never mandatory (ADR-016). |

### 14.1 Official references

SonarQube Community Build:
- Linux pre-installation (kernel limits): https://docs.sonarsource.com/sonarqube-community-build/server-installation/pre-installation/linux
- System properties (`sonar.web.context`, telemetry, update centre, JVM options, paths, JDBC): https://docs.sonarsource.com/sonarqube-community-build/server-installation/system-properties/system-properties
- Database requirements: https://docs.sonarsource.com/sonarqube-community-build/setup-and-upgrade/installation-requirements/database-requirements
- Analyzer licence (SSALv1): https://community.sonarsource.com/t/a-new-sonar-license-for-sonarqube-analyzers/130731 · https://www.sonarsource.com/license/ssal-1-0-0/
- Languages overview: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/overview
- Java: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/java
- Kotlin: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/kotlin
- C#: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/csharp
- VB.NET: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/vb-dotnet
- Go: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/go
- Python: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/python
- JavaScript/TypeScript/CSS: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/javascript-typescript-css
- PHP: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/php-analysis
- User accounts (forced authentication, anonymous endpoints, Anyone removal): https://docs.sonarsource.com/sonarqube-community-build/instance-administration/security/user-accounts
- Project permissions (public/private): https://docs.sonarsource.com/sonarqube-community-build/project-administration/setting-project-permissions
- User permissions and templates: https://docs.sonarsource.com/sonarqube-community-build/instance-administration/user-management/user-permissions
- Tokens: https://docs.sonarsource.com/sonarqube-community-build/user-guide/managing-tokens
- Web API: https://docs.sonarsource.com/sonarqube-community-build/extension-guide/web-api
- Release notes (26.10/26.11): https://docs.sonarsource.com/sonarqube-community-build/server-update-and-maintenance/release-notes
- Telemetry: https://docs.sonarsource.com/sonarqube-community-build/instance-administration/system-functions/telemetry

Microsoft:
- Entra OAuth for Azure DevOps: https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/entra-oauth
- Scopes: https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/oauth
- Legacy Azure DevOps OAuth (deprecation): https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/azure-devops-oauth
- Redirect URI restrictions: https://learn.microsoft.com/entra/identity-platform/reply-url
- REST scopes: Accounts https://learn.microsoft.com/rest/api/azure/devops/account/accounts/list · Profiles https://learn.microsoft.com/rest/api/azure/devops/profile/profiles/get · Projects https://learn.microsoft.com/rest/api/azure/devops/core/projects/list · Repositories https://learn.microsoft.com/rest/api/azure/devops/git/repositories/list · Refs https://learn.microsoft.com/rest/api/azure/devops/git/refs/list
- Application access policies: https://learn.microsoft.com/azure/devops/organizations/accounts/change-application-access-policies
- WSL configuration: https://learn.microsoft.com/windows/wsl/wsl-config

GitHub:
- User access tokens for GitHub Apps (PKCE, expiry): https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
- Callback URL: https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-user-authorization-callback-url
- Refreshing tokens: https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens
- Choosing permissions (Contents for clone): https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app
- Installations API: https://docs.github.com/en/rest/apps/installations
- Permissions required for GitHub Apps: https://docs.github.com/en/rest/overview/permissions-required-for-github-apps
- Fine-grained PATs: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
- Org PAT policy: https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/setting-a-personal-access-token-policy-for-your-organization

Docker / Linux:
- Compose networks (`internal`): https://docs.docker.com/reference/compose-file/networks/
- Engine 26.0 release notes (internal-network DNS, CVE-2024-29018): https://docs.docker.com/engine/release-notes/26.0/
- tmpfs mounts: https://docs.docker.com/engine/storage/tmpfs/
- Resource constraints (memory/swap): https://docs.docker.com/engine/containers/resource_constraints/
- cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html
- Docker Desktop licence: https://docs.docker.com/subscription/desktop-license/

Tools:
- Trivy DB configuration: https://trivy.dev/latest/docs/configuration/db/ · Air-gap/hosts: https://trivy.dev/latest/docs/advanced/air-gap/ · Language coverage: https://trivy.dev/latest/docs/coverage/language/ · Java: https://trivy.dev/latest/docs/coverage/language/java/ · Telemetry: https://trivy.dev/docs/dev/guide/advanced/telemetry/
- Trivy compromise: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 · https://www.aquasec.com/blog/trivy-supply-chain-attack/
- Semgrep supported languages: https://semgrep.dev/docs/supported-languages · Licensing: https://semgrep.dev/docs/licensing · Rules License: https://semgrep.dev/legal/rules-license · Metrics: https://semgrep.dev/docs/metrics/
- Checkov CLI: https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html · Helm: https://www.checkov.io/7.Scan%20Examples/Helm.html · Kustomize: https://www.checkov.io/7.Scan%20Examples/Kustomize.html
- Gitleaks: https://github.com/gitleaks/gitleaks
- Git config (`http.proxy`, `core.hooksPath`, `protocol.*`): https://git-scm.com/docs/git-config
