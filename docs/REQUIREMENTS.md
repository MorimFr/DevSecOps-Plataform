# Requirements

> Status: **Draft — Phase 00**. IDs are stable: reference them in code, tests and PRs (e.g. `FR-ANL-04`).
> Priority: **M** = Must (v1.0.0), **S** = Should, **C** = Could (post-1.0).

## 1. Context

A private, self-hosted platform that runs security and code-quality analyses on demand and consolidates the
results of several tools in one web UI. It is a single-operator tool. There is **no administrative login**, and
authentication exists only to reach private repositories.

## 2. Stakeholders

| Stakeholder | Interest |
|---|---|
| Operator / owner | Runs the platform locally or on a VPS/Azure; wants low maintenance and privacy. |
| Analyst (user) | Selects a source, runs an analysis, reads and exports results. Locally, the same person as the operator. |
| Repository owners | Their code is only read, never modified, retained or leaked. |

## 3. Functional requirements

### 3.1 Sources (FR-SRC)

| ID | Requirement | Pri |
|---|---|---|
| FR-SRC-01 | Connect to **GitHub**, authenticate, and select organization/owner → repository → branch. | M |
| FR-SRC-02 | Connect to **Azure DevOps** via **Microsoft Entra ID** and select organization → project → repository → branch. | M |
| FR-SRC-03 | Import from a **Git repository URL** (HTTPS) with an optional branch/ref. | M |
| FR-SRC-04 | Import from a **local directory** chosen from an operator-configured allowlist. | M |
| FR-SRC-05 | Import a **ZIP upload** within configured limits. | M |
| FR-SRC-06 | All sources produce the same workspace snapshot consumed by the same scan engine. | M |
| FR-SRC-07 | Provider access is **read-only**. The platform never writes to, comments on or changes settings of a repository. | M |
| FR-SRC-08 | The user can disconnect a provider, which erases its tokens from memory immediately. | M |
| FR-SRC-09 | Fallback authentication with a user-supplied read-only token (fine-grained PAT / ADO PAT), held in memory only. | S |
| FR-SRC-10 | Optional Git-history scan for secrets (Gitleaks `git` mode) with a configurable depth cap. | S |

### 3.2 Analysis engine (FR-ANL)

| ID | Requirement | Pri |
|---|---|---|
| FR-ANL-01 | Only **one analysis** may run at a time (MVP). A second submission is rejected with a clear message. | M |
| FR-ANL-02 | Scanners run **sequentially** in a configurable order. | M |
| FR-ANL-03 | The engine exposes an executor abstraction so that parallel execution can be added without changing adapters. | M |
| FR-ANL-04 | Per-scanner progress and status: pending, running, succeeded, failed, timed out, skipped, cancelled. | M |
| FR-ANL-05 | The user can **cancel** a running analysis. Running tool processes are terminated within 10 s. | M |
| FR-ANL-06 | A scanner failure does **not** stop the pipeline. The remaining scanners still run. | M |
| FR-ANL-07 | Results produced with at least one failed/timed-out applicable scanner are explicitly labelled **PARTIAL** in the UI and in every export. | M |
| FR-ANL-08 | Scanners that do not apply (e.g. no IaC files for Checkov) are reported as **skipped**, with the reason. | M |
| FR-ANL-09 | The analysis uses only the five integrated tools: SonarQube/SonarScanner, Semgrep CE, Trivy, Gitleaks, Checkov. | M |
| FR-ANL-10 | Each scanner is an independent adapter. Adding one requires no change to core, API or UI code. | M |
| FR-ANL-11 | The user can choose which scanners to run for an analysis (all are selected by default). | S |
| FR-ANL-12 | Per-tool and global timeouts are configurable. | M |

### 3.3 Results (FR-RES)

| ID | Requirement | Pri |
|---|---|---|
| FR-RES-01 | Normalize all findings into one schema (category, severity, location, rule, references). | M |
| FR-RES-02 | **Deduplicate** findings across and within tools while keeping every originating tool visible. | M |
| FR-RES-03 | **Consolidated view**: summary by severity/category/tool, filterable/sortable finding list, finding detail. | M |
| FR-RES-04 | **Per-tool view** showing the findings as each tool reported them. | M |
| FR-RES-05 | Link to the **native SonarQube UI** for the analysis project while it exists. | M |
| FR-RES-06 | Mask secrets in all results, views and exports. | M |
| FR-RES-07 | Show tool versions, rule-pack versions and DB timestamps used for the analysis. | M |
| FR-RES-08 | Show findings marked as suppressed in source (`nosemgrep`, `NOSONAR`, etc.) separately. | S |

### 3.4 Export (FR-EXP)

| ID | Requirement | Pri |
|---|---|---|
| FR-EXP-01 | Export as **JSON** (versioned, documented schema). | M |
| FR-EXP-02 | Export as **HTML** (single self-contained file, no external requests, no scripts). | M |
| FR-EXP-03 | Export as **PDF**. | M |
| FR-EXP-04 | Exports include the PARTIAL banner, the coverage table, the source descriptor (no credentials) and the generation time. | M |
| FR-EXP-05 | Exports are generated on demand and streamed. They are not stored server-side. | M |

### 3.5 Retention (FR-RET)

| ID | Requirement | Pri |
|---|---|---|
| FR-RET-01 | Results are retained for **60 minutes after the analysis reaches a terminal state**, then purged automatically. | M |
| FR-RET-02 | **Discard Analysis** purges results, workspace and SonarQube project immediately, after confirmation. | M |
| FR-RET-03 | **No permanent history**: no analysis list persists across expiry or restart. | M |
| FR-RET-04 | The UI shows the remaining retention time. | M |
| FR-RET-05 | Purge on startup removes leftovers from crashed runs (workspaces, SonarQube projects with the platform prefix, intake files). | M |
| FR-RET-06 | A new analysis can start while a previous completed result is still retained. Only *running* analyses are limited to one. | S |

### 3.6 UI and UX (FR-UI)

| ID | Requirement | Pri |
|---|---|---|
| FR-UI-01 | Premium, professional, minimalist design (shadcn/ui-based design system). | M |
| FR-UI-02 | **Dark mode default**, light mode optional. | M |
| FR-UI-03 | **English default**, **Brazilian Portuguese** alternative. All strings are externalized. | M |
| FR-UI-04 | **Settings** menu to change language and theme. | M |
| FR-UI-05 | Preferences are stored in **localStorage** (only `theme` and `language`). | M |
| FR-UI-06 | Responsive layout (≥ 360 px wide through desktop). | M |
| FR-UI-07 | Served on `127.0.0.1:3000`. | M |
| FR-UI-08 | Accessible: keyboard navigation, visible focus, WCAG 2.2 AA contrast in both themes. | S |
| FR-UI-09 | No administrative login screen. | M |

## 4. Non-functional requirements

### 4.1 Security and privacy (NFR-SEC)

| ID | Requirement | Pri |
|---|---|---|
| NFR-SEC-01 | Secure by design. Threat model maintained in [THREAT-MODEL.md](THREAT-MODEL.md). | M |
| NFR-SEC-02 | Provider tokens and sessions are **in memory only**: never on disk, in logs, in browser storage, in URLs or in child-process argv. | M |
| NFR-SEC-03 | No credentials or secrets in logs. Redaction is applied centrally and tested with canary secrets. | M |
| NFR-SEC-04 | Each analysis gets a temporary, isolated workspace that is wiped on every exit path. | M |
| NFR-SEC-05 | Protection against Zip Slip, Zip Bomb, Path Traversal, SSRF and Command/Argument Injection. | M |
| NFR-SEC-06 | Containers run as non-root, drop all capabilities, use `no-new-privileges` and never mount the Docker socket. | M |
| NFR-SEC-07 | CPU, memory, PID and time limits on every container and every tool execution. | M |
| NFR-SEC-08 | No execution of repository code, build scripts, hooks or package-manager lifecycle scripts. | M |
| NFR-SEC-09 | Telemetry disabled for every tool that supports disabling it. Residual outbound calls are documented. | M |
| NFR-SEC-10 | Every image, tool, rule pack and dependency pinned (version + digest/checksum). Updates follow a controlled procedure. | M |
| NFR-SEC-11 | Remote deployment requires an access-control layer in front of the platform. | M |
| NFR-SEC-12 | Defense against browser-based attacks on the local service (DNS rebinding, CSRF, XSS via findings). | M |
| NFR-SEC-13 | Limits of physical data erasure (PostgreSQL, Elasticsearch, Docker volumes) are documented. | M |

### 4.2 Performance and resources (NFR-PERF)

| ID | Requirement | Target |
|---|---|---|
| NFR-PERF-01 | Idle footprint of the full stack | ≤ 4 GiB RAM (SonarQube dominates) |
| NFR-PERF-02 | Analysis of a ~50k LOC repository on the reference host (4 vCPU/8 GiB) | ≤ 10 min end-to-end |
| NFR-PERF-03 | UI first contentful paint (local) | ≤ 1.5 s |
| NFR-PERF-04 | Progress latency (tool state change → UI) | ≤ 2 s |
| NFR-PERF-05 | Cold start of the stack until healthy | ≤ 3 min |

### 4.3 Maintainability and portability (NFR-MNT)

| ID | Requirement |
|---|---|
| NFR-MNT-01 | One `docker compose up` starts the whole platform. Environment differences go in override files only. |
| NFR-MNT-02 | Runs on Linux amd64. arm64 is best-effort (verified in Phase 08). |
| NFR-MNT-03 | Type-checked Python (mypy strict on core packages) and TypeScript (`strict`). |
| NFR-MNT-04 | Architecture decisions recorded as ADRs in [DECISIONS.md](DECISIONS.md). |
| NFR-MNT-05 | No mandatory paid service anywhere in the toolchain. |

### 4.4 Reliability (NFR-REL)

| ID | Requirement |
|---|---|
| NFR-REL-01 | Health checks for all five containers. Dependent services start in order (`depends_on: condition: service_healthy`). |
| NFR-REL-02 | A crash of any component never leaves user data behind after the next start (startup sweep). |
| NFR-REL-03 | The platform degrades gracefully when SonarQube is unavailable: the Sonar adapter fails and the others continue (PARTIAL). |

## 5. Constraints (approved)

- Docker Compose with exactly five containers: `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`.
- Backend: Python + FastAPI, **no database of its own**. PostgreSQL is exclusive to SonarQube.
- Frontend: React, Vite, TypeScript, Tailwind CSS, shadcn/ui.
- **Not used initially:** GitHub Actions as analysis engine, Tailscale, n8n, Redis, Celery, Kubernetes, DefectDojo,
  SQLite, AI APIs, mandatory paid services.
- Private, proprietary project.

## 6. Assumptions

| ID | Assumption |
|---|---|
| A-01 | Single operator and single concurrent user per deployment. Multi-user isolation is out of scope. |
| A-02 | The operator can register a GitHub App and an Entra ID app registration (or skip those providers). |
| A-03 | The host can set `vm.max_map_count` (required by SonarQube's Elasticsearch). |
| A-04 | Losing results on restart is acceptable (consistent with "no permanent history"). |
| A-05 | Analysed repositories may be hostile. They are treated as untrusted input. |

## 7. Out of scope (v1.0.0)

- Multi-user accounts, RBAC, audit trail of analyses.
- Concurrent analyses, scheduled/recurring scans, CI/CD integration, PR decoration.
- DAST, container-image scanning of registries, SBOM publishing (Trivy SBOM output is a candidate for later).
- Building/compiling projects (deliberately excluded for security).
- Persistent storage of reports or trend history.

## 8. Open questions (need a decision before the phase indicated)

| ID | Question | Recommended default | Needed by |
|---|---|---|---|
| Q-01 | Native SonarQube UI access model (ADR-008): anonymous browse limited to loopback vs generated viewer credentials. | Anonymous browse of `dsp-*` projects, only behind loopback/access layer | Phase 03 |
| Q-02 | Default Git history depth for secret scanning. | Shallow (depth 1). History scan opt-in with a cap of 500 commits | Phase 04 |
| Q-03 | Git URL provider: support private repositories with a one-shot credential in v1.0? | Yes, HTTPS + token only, never in the URL | Phase 04 |
| Q-04 | Remote access layer for VPS/Azure (ADR-015). | SSH tunnel for v1.0. Identity-aware reverse proxy documented as an option | Phase 07 |
| Q-05 | ZIP limits. | 200 MiB compressed, 1 GiB extracted, 100k entries, ratio 100:1 | Phase 04 |
| Q-06 | Should Trivy's license scanner be enabled by default? | No (opt-in) | Phase 03 |
| Q-07 | Project CI for the platform's own code (GitHub Actions is excluded only as the *analysis engine*). | Local `make check` first. CI provider decided in Phase 08 | Phase 08 |
| Q-08 | Documentation language (currently English). | English, with a pt-BR user guide at release | Phase 09 |
