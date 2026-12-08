# Requirements

> Status: **Phase 00 — final review revision (2026-12-07)**. Functional requirements and stack **approved** by
> the owner. IDs are stable. Priority: **M** = Must (v1.0.0), **S** = Should, **C** = Could.
> Every acceptance criterion is measurable. The verifying test families are listed in
> [TESTING-STRATEGY.md](TESTING-STRATEGY.md) §10 (traceability).

## 1. Context

A private, self-hosted platform that runs security and code-quality analyses on demand and consolidates the results
of several tools. Single operator. **No administrative login.** Authentication only reaches private repositories.

## 2. Stakeholders

| Stakeholder | Interest |
|---|---|
| Operator/owner | Runs the platform locally or remotely; low maintenance, privacy. |
| Analyst | Selects a source, runs an analysis, reads and exports results (locally, usually the operator). |
| Repository owners | Code is only read, never modified, retained or leaked. |

## 3. Functional requirements

### 3.1 Sources (FR-SRC)

| ID | Requirement | Pri | Acceptance (measurable) |
|---|---|---|---|
| FR-SRC-01 | GitHub: connect, select owner/org → repository → branch. | M | Listing and analysis succeed with a GitHub App user token that has only `Contents: read` + `Metadata: read`. |
| FR-SRC-02 | Azure DevOps via Microsoft Entra ID: select organization → project → repository → branch. | M | Works with an Entra token whose consented delegated permissions are only `vso.profile` + `vso.code`. |
| FR-SRC-03 | Git URL over HTTPS, public **and private** repositories, with a temporary credential when needed (Q-03). The host must be on the operator's Git-host allowlist (P-01). | M | The credential is never in a URL, argv, log or disk (canary test). Hosts not on the allowlist are rejected with `EGRESS_HOST_NOT_ALLOWED`. |
| FR-SRC-04 | Local directory from an operator-configured allowlist. | M | Traversal corpus 100 % rejected. |
| FR-SRC-05 | ZIP upload: ≤ 200 MiB compressed, ≤ 1 GiB extracted, ≤ 100,000 entries, compression ratio ≤ 100:1 (Q-05). | M | Each limit is enforced at its exact threshold (boundary tests). |
| FR-SRC-06 | All sources produce the same workspace snapshot for the same engine. | M | One engine code path, verified by contract tests per provider. |
| FR-SRC-07 | Read-only provider access: no writes, comments or settings changes. | M | The provider client allowlists only read endpoints/methods (unit test). |
| FR-SRC-08 | Disconnecting a provider erases its tokens from memory immediately. | M | Session store holds no credential after disconnect (unit test). |
| FR-SRC-09 | Fallback read-only PAT (GitHub fine-grained `Contents: read`; Azure DevOps `Code (Read)`), memory only. | M | Same canary tests as OAuth tokens. |
| FR-SRC-10 | Shallow clone by default. Optional Git history scan limited to **500 commits** (Q-02). | M | Clone depth is 1 by default and ≤ 500 with history enabled. Truncation is reported. |

### 3.2 Analysis engine (FR-ANL)

| ID | Requirement | Pri | Acceptance |
|---|---|---|---|
| FR-ANL-01 | One **active** analysis at a time. | M | A second submission returns `409` while one is active. |
| FR-ANL-02 | Sequential scanner execution in a configurable order. | M | Never more than one tool process tree at a time (process audit). |
| FR-ANL-03 | Executor abstraction prepared for future parallelism. | M | Adapters write only to their own output dir (contract test). |
| FR-ANL-04 | Per-scanner status: `NOT_SELECTED`, `NOT_APPLICABLE`, `PENDING`, `RUNNING`, `SUCCEEDED`, `LIMITED`, `FAILED`, `TIMED_OUT`, `CANCELLED`. | M | Each status reachable in tests. The UI shows a status change within 2 s. |
| FR-ANL-05 | Cancel a running analysis. | M | Tool process group gone within 10 s. Workspace wiped within 15 s. |
| FR-ANL-06 | A scanner failure does not stop the pipeline. | M | With one forced failure, all remaining selected tools still run. |
| FR-ANL-07 | Analysis classification exactly as defined in ARCHITECTURE §5.1 (`COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`). | M | Table-driven tests cover every status combination. |
| FR-ANL-08 | Not-selected and not-applicable scanners never cause `PARTIAL` on their own. | M | Covered by the classification tests. |
| FR-ANL-09 | Tools: SonarQube/SonarScanner, Semgrep CE, Trivy, Gitleaks, Checkov. | M | — |
| FR-ANL-10 | Each tool is an independent adapter. A new tool needs no core/API/UI change. | M | A test adapter registered at runtime appears in the UI and reports. |
| FR-ANL-11 | User selects which scanners to run (default: all). | M | — |
| FR-ANL-12 | Per-tool and global timeouts, configurable. | M | Defaults in SECURITY §5.4. Timeout → `TIMED_OUT`. |
| FR-ANL-13 | Findings never count as operational failures. | M | Fixtures with findings yield `SUCCEEDED`/`LIMITED`, never `FAILED`. |
| FR-ANL-14 | No network egress from the scanner during `SCANNING`/`FINALIZING`. | M | Egress test: connection attempts from the scanner fail during scanning. |

### 3.3 Coverage and results (FR-COV, FR-RES)

| ID | Requirement | Pri | Acceptance |
|---|---|---|---|
| FR-COV-01 | Detect languages, ecosystems and IaC types in the snapshot (inventory). | M | Fixture inventories match the expected sets. |
| FR-COV-02 | A coverage report per analysis following [COVERAGE-MATRIX.md](COVERAGE-MATRIX.md): per tool × detected content: FULL/REDUCED/UNAVAILABLE + reason. | M | Present in the UI and in all three exports. |
| FR-COV-03 | Never present a limited analysis as complete: `PARTIAL` banner, coverage gaps and edition limitations shown before the findings. | M | UI and export tests assert presence and position. |
| FR-COV-04 | No build or script of the analysed project is executed to improve coverage. | M | Hostile fixtures with build hooks leave no sentinel. |
| FR-RES-01 | Normalized finding schema. | M | Schema validation on all adapter outputs. |
| FR-RES-02 | Deduplication across and within tools, keeping all origins. | M | Golden dedup fixtures: expected merge count. |
| FR-RES-03 | Consolidated view: summary, filterable/sortable list, detail. | M | — |
| FR-RES-04 | Per-tool view. | M | — |
| FR-RES-05 | Link to the native SonarQube UI (read-only, anonymous, within the trust boundary) while the project exists (Q-01). | M | Anonymous browse works. Anonymous analysis/admin attempts are refused. |
| FR-RES-06 | Secrets masked in all platform views and exports. | M | Canary secrets never appear unmasked. |
| FR-RES-07 | Tool, rule-pack and vulnerability-DB versions/timestamps shown. | M | Present in UI and exports. |
| FR-RES-08 | In-source suppressions shown separately. | S | — |

### 3.4 Export (FR-EXP)

| ID | Requirement | Pri | Acceptance |
|---|---|---|---|
| FR-EXP-01 | JSON export with a versioned, published JSON Schema. | M | Validates against the schema. |
| FR-EXP-02 | HTML export: single self-contained file, no scripts, no external requests. | M | Static check: no `<script>`, no external URLs. |
| FR-EXP-03 | PDF export. | M | Renders with the deny-all fetcher. 10k findings in ≤ 60 s. |
| FR-EXP-04 | Exports include classification, per-tool status, coverage report, limitations, source descriptor (no credentials), timestamps. | M | — |
| FR-EXP-05 | Exports are generated on demand, streamed, never stored server-side. | M | No export file exists in any container filesystem after a download. |

### 3.5 Retention and data lifecycle (FR-RET)

| ID | Requirement | Pri | Acceptance |
|---|---|---|---|
| FR-RET-01 | Results retained **60 minutes** after the terminal state, then purged. | M | Fake clock: available at 59:59, gone by 60:00 + 30 s. |
| FR-RET-02 | **Discard Analysis** purges results, workspace, SonarQube project and its token immediately. | M | All artefacts gone within 30 s (API, filesystem and SonarQube checks). |
| FR-RET-03 | No permanent history. | M | After a restart, no analysis is listed. |
| FR-RET-04 | The UI shows the remaining retention time. | M | — |
| FR-RET-05 | Cleanup after expiry, discard, **cancellation**, **failure** and **restart** (startup sweep). | M | Each path verified to remove workspace, Sonar project and token. |
| FR-RET-06 | A new analysis may start while a previous result is retained. | S | — |
| FR-RET-07 | In the scanner and backend, source code, uploads and raw tool output are held in **tmpfs**, never on persistent disk. SonarQube keeps its copy on its named volumes until the project is **logically** deleted. Residual disk persistence is documented (ADR-022, SECURITY §9). | M | A canary string from the fixture is not found in any Docker volume or container writable layer **other than the SonarQube/PostgreSQL volumes** after an analysis. After purge, the SonarQube project is not retrievable through the API. |

### 3.6 UI and UX (FR-UI)

| ID | Requirement | Pri | Acceptance |
|---|---|---|---|
| FR-UI-01 | Premium, professional, minimalist design (shadcn/ui-based). | M | Design review sign-off at the Phase 06 gate. |
| FR-UI-02 | Dark mode default, light mode optional. | M | — |
| FR-UI-03 | English default, pt-BR alternative. All strings externalized. | M | i18n completeness check: 0 missing keys. |
| FR-UI-04 | Settings menu for language and theme. | M | — |
| FR-UI-05 | `localStorage` holds only `theme` and `language`. | M | E2E assertion. |
| FR-UI-06 | Responsive, ≥ 360 px. | M | Snapshots at 360/768/1280/1920 px. |
| FR-UI-07 | Served on `127.0.0.1:3000`. | M | Host port listing shows only this socket. |
| FR-UI-08 | Accessibility: keyboard navigation, focus, WCAG 2.2 AA contrast in both themes. | S | axe: 0 serious/critical violations. |
| FR-UI-09 | No administrative login screen. | M | — |

## 4. Non-functional requirements

### 4.1 Security and privacy (NFR-SEC)

| ID | Requirement | Pri |
|---|---|---|
| NFR-SEC-01 | Secure by design; threat model maintained with threat → control → test traceability. | M |
| NFR-SEC-02 | Provider tokens and sessions in memory only: never on disk, in logs, browser storage, URLs or child-process argv. | M |
| NFR-SEC-03 | No credentials or secrets in logs (central redaction, canary-tested). | M |
| NFR-SEC-04 | Temporary, isolated, tmpfs-backed workspaces wiped on every exit path. | M |
| NFR-SEC-05 | Protection against Zip Slip, Zip Bomb, Path Traversal, SSRF, Command/Argument Injection, CSRF and DNS rebinding. | M |
| NFR-SEC-06 | Non-root containers, all capabilities dropped, `no-new-privileges`, no Docker socket, no privileged containers. | M |
| NFR-SEC-07 | CPU, memory, swap, PID and time limits on all containers and tool runs. | M |
| NFR-SEC-08 | No execution of repository code, builds, hooks or package-manager scripts. | M |
| NFR-SEC-09 | **Network isolation** of the scanner: no direct internet route, no external DNS. Egress only through the backend gateway: `CONNECT` only, not a generic proxy, deny by default, explicitly allowlisted destinations, time-boxed windows for acquisition and controlled DB updates, **always closed while scanners run**. Telemetry flags are additional, not a substitute. | M |
| NFR-SEC-10 | Every image, tool, rule pack and dependency pinned (version + digest/checksum); controlled updates. | M |
| NFR-SEC-11 | Remote deployments only through an access-control layer: **SSH tunnel** for v1.0 (Q-04). | M |
| NFR-SEC-12 | Clear separation and documentation of logical deletion vs physical erasure (logs, swap, PostgreSQL WAL, Elasticsearch, Docker storage). | M |
| NFR-SEC-13 | Security controls are reported as validated only after they are implemented and their tests pass. | M |

### 4.2 Performance and resources (NFR-PERF)

Targets set by the owner (P-02). They are **validated by benchmarks during implementation**, and no host size is a
requirement before that.

| ID | Requirement | Target |
|---|---|---|
| NFR-PERF-01 | Whole stack at rest | ≤ 3 GiB RAM (measured with `docker stats`) |
| NFR-PERF-02 | Whole stack during an analysis (peak) | ≤ 6 GiB RAM |
| NFR-PERF-08 | Future deployability | Full journey works on a 4 vCPU / 8 GiB Linux host (verified in Phase 08) |
| NFR-PERF-03 | ~50k LOC repository on a 4 vCPU host | ≤ 10 min end-to-end |
| NFR-PERF-04 | UI first contentful paint (local) | ≤ 1.5 s |
| NFR-PERF-05 | Tool state change → UI | ≤ 2 s |
| NFR-PERF-06 | Cold start until all services healthy (including SonarQube bootstrap) | ≤ 4 min |
| NFR-PERF-07 | Workspace capacity | Snapshots up to 1 GiB. Larger fail with an explicit reason |

### 4.3 Maintainability and portability (NFR-MNT)

| ID | Requirement |
|---|---|
| NFR-MNT-01 | One `docker compose up` starts the platform. Environment differences go in override files only. |
| NFR-MNT-02 | Supported: Linux amd64 (reference), Windows 11 + WSL2 (Docker Desktop within licence terms, or Docker Engine in WSL2), Linux VPS, Azure Linux VM. arm64 best effort. |
| NFR-MNT-03 | Docker Engine ≥ 26.0 (internal-network DNS isolation). |
| NFR-MNT-04 | Typed Python (mypy strict on core packages), TypeScript `strict`. |
| NFR-MNT-05 | Decisions recorded as ADRs. |
| NFR-MNT-06 | No mandatory paid service. |
| NFR-MNT-07 | Validation and tests run locally (`make check`) and in the project's CI on GitHub Actions (ADR-034, revised 2026-12-08): the fast checks on every pull request, the heavy test groups by manual dispatch. CI validates this repository only and is never the platform's analysis engine. |

### 4.4 Reliability (NFR-REL)

| ID | Requirement |
|---|---|
| NFR-REL-01 | Health checks on all five containers, with ordered start (`service_healthy`). |
| NFR-REL-02 | A crash never leaves user data behind after the next start (startup sweep, tmpfs). |
| NFR-REL-03 | SonarQube unavailable → SonarQube adapter `FAILED`, others continue (`PARTIAL`). |

## 5. Constraints (approved — unchanged)

- Docker-first, self-hosted. Exactly five containers: `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`.
- Backend: Python + FastAPI, **no database of its own**. PostgreSQL exclusive to SonarQube.
- Frontend: React, Vite, TypeScript, Tailwind CSS, shadcn/ui.
- No platform admin login. Providers: GitHub, Azure DevOps, Git URL, Local Directory, ZIP upload.
- Temporary sessions and credentials. One analysis at a time. Sequential scanners in the MVP.
- 60-minute retention, Discard Analysis, PDF/HTML/JSON export.
- Premium UI. Dark mode and English by default. Light mode and pt-BR optional. Exposure on `127.0.0.1:3000`.
- **Not used:** GitHub Actions as the analysis engine, Tailscale, n8n, Redis, Celery, Kubernetes, DefectDojo, SQLite,
  AI APIs, mandatory paid services.
- Private, proprietary project.

## 6. Assumptions

| ID | Assumption |
|---|---|
| A-01 | Single operator / single concurrent user per deployment. |
| A-02 | The operator can register a GitHub App and an Entra ID app (including a manifest edit), or skip those providers. |
| A-03 | The host can set `vm.max_map_count` and give Docker enough memory for the measured peak (target ≤ 6 GiB). |
| A-04 | Losing results on restart is acceptable. |
| A-05 | Analysed repositories may be hostile. |
| A-06 | Repository snapshots fit in ~1 GiB (MVP). |

## 7. Out of scope (v1.0.0)

Multi-user accounts and RBAC. Analysis audit trail. Concurrent analyses. Scheduled scans. CI integration. DAST.
Registry image scanning. Building projects. Persistent reports and trends. Submodules and Git LFS content.
Disk-backed workspaces for very large repositories. Helm/Kustomize rendering.

## 8. Decisions on former open questions (approved by the owner, 2026-12-07)

| ID | Decision | Reflected in |
|---|---|---|
| Q-01 | Anonymous, read-only viewing of the temporary SonarQube projects, only within the platform's trust boundary. Admin operations and analysis execution require authentication. **Validated as feasible** (public `dsp-*` projects + `forceAuthentication=false`, "Anyone" group removed in CB 26.10). | ADR-008, ARCHITECTURE §8.2 |
| Q-02 | Shallow clone by default. Optional history analysis capped at 500 commits. | FR-SRC-10 |
| Q-03 | Git URL over HTTPS for public and private repositories, with a temporary credential when needed. | FR-SRC-03, ADR-004 |
| Q-04 | SSH tunnel as the initial remote access strategy. | ADR-015 |
| Q-05 | ZIP ≤ 200 MiB compressed, ≤ 1 GiB extracted, ≤ 100,000 entries, ratio ≤ 100:1. | FR-SRC-05, SECURITY §5.1 |
| Q-06 | Trivy licence scanner optional, disabled by default. | ARCHITECTURE §7 |
| Q-07 | Local validation and tests first. The project's own CI/CD is evaluated later. **Revised 2026-12-08 (ADR-034):** GitHub Actions validates the project (fast CI per pull request, heavy groups by dispatch). Browser, performance and platform-matrix tests stay local. | NFR-MNT-07, ADR-034 |
| Q-08 | Technical documentation in English. pt-BR user guide at release. | Phase 09 |

## 9. Owner decisions on the final review (2026-12-07)

| ID | Decision | Reflected in |
|---|---|---|
| P-01 | Egress gateway **approved with conditions**: no new containers or dependencies, not a generic proxy, deny by default with explicitly authorized destinations, closed while scanners run, negative security/isolation tests. | ADR-021, NFR-SEC-09, ST-NET-* |
| P-02 | Resource targets: ≤ 3 GiB at rest, ≤ 6 GiB during analyses, future 4 vCPU / 8 GiB, repositories ≤ 1 GiB, all validated by benchmarks. tmpfs kept for the scanner (with limits and swap protection). SonarQube/PostgreSQL on named volumes with logical deletion and documented residual persistence. | ADR-022, NFR-PERF-*, ARCHITECTURE §12, SECURITY §9 |
| P-03 | `/sonarqube` is the priority. `127.0.0.1:3001` is approved only as a fallback, without bypassing remote-access protection. | ADR-012 |
| P-04 | Residual risks presented individually, then decided by the owner (2026-12-07): all accepted, RR-1/3/5/7 with binding conditions. | THREAT-MODEL §6, final review §6 |
| P-05 | Coverage limitations accepted. Never simulate coverage or present incomplete results as complete. | ADR-023, FR-COV-03 |

Phase 00 final approval and risk decisions: [reviews/PHASE-00-FINAL-REVIEW.md](reviews/PHASE-00-FINAL-REVIEW.md) §13.
