# Architecture

> Status: **Draft — Phase 00 (Project Planning)**. Nothing described here is implemented yet.
> Last validated against official documentation: 2026-12-07.

## 1. Purpose and scope

The DevSecOps Platform is a private, self-hosted, Docker-first web application that runs security and
code-quality analyses **on demand** against a single source tree and consolidates the results of several
independent tools into one interface. It keeps **no permanent history**: an analysis and everything derived
from it lives for at most 60 minutes after completion (or until the user discards it).

Target environments, in order:

1. Local workstation (Docker Engine or Docker Desktop), UI on `http://127.0.0.1:3000`.
2. Single Linux VPS.
3. Microsoft Azure (single Linux VM running Docker Compose — see ADR-015).

## 2. Architectural principles

| Principle | Consequence |
|---|---|
| Secure by design | Untrusted input (repositories, archives, URLs, tool output) is handled only in the `scanner` container, never in the component holding user tokens longer than needed. |
| Ephemeral by default | No application database. State lives in process memory and in ephemeral workspaces that are wiped on discard, expiry, failure and startup. |
| Least privilege | Non-root containers, `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystems where feasible, no Docker socket, segmented networks. |
| Modularity | Scanners and source providers are plug-in adapters behind stable interfaces. The core never references a concrete tool. |
| Simplicity | Five containers, one Compose file, one analysis at a time, sequential execution. No queue broker, no cache server, no orchestrator. |
| Offline-first | Rules and vulnerability databases are vendored or refreshed only by an explicit, controlled operation. Telemetry is disabled wherever supported. |
| Reproducibility | Every image, tool, rule pack and dependency is pinned (version + digest/checksum). |

## 3. Container view

```
                          Host (127.0.0.1 only)
                                  │ :3000
┌─────────────────────────────────▼──────────────────────────────────┐
│ frontend  (nginx-unprivileged, static React SPA)                   │
│   /            → SPA assets                                        │
│   /api/*       → backend:8000                                      │
│   /sonarqube/* → sonarqube:9000  (sonar.web.context=/sonarqube)    │
└───────────┬──────────────────────────────────────┬─────────────────┘
            │ net: edge                            │ net: sonar-ui
┌───────────▼────────────────────┐                 │
│ backend (Python, FastAPI)      │                 │
│ • REST + SSE API               │                 │
│ • provider auth (GitHub, ADO)  │◄── egress ──► GitHub / Entra / ADO APIs
│ • in-memory sessions & tokens  │                 │
│ • analysis lifecycle, TTL      │                 │
│ • dedup, reporting, exports    │                 │
└───────────┬────────────────────┘                 │
            │ net: core (internal)                 │
┌───────────▼────────────────────┐    ┌────────────▼──────────────────┐
│ scanner (custom image)         │    │ sonarqube (Community Build)   │
│ • scan engine (worker API)     │───►│ • web + compute engine + ES   │
│ • source acquisition           │core│ • no egress                   │
│ • adapters: sonar-scanner,     │    └────────────┬──────────────────┘
│   semgrep, trivy, gitleaks,    │                 │ net: db (internal)
│   checkov                      │    ┌────────────▼──────────────────┐
│ • safe extract / clone         │    │ postgres (SonarQube only)     │
└───────────┬────────────────────┘    └───────────────────────────────┘
            │ egress (git clone, DB/rules refresh — controlled)
            ▼
```

### 3.1 Containers

| Container | Image basis | Responsibility | Persistent state |
|---|---|---|---|
| `frontend` | `nginxinc/nginx-unprivileged` (pinned digest) serving a Vite build | Serves the SPA; single published port; reverse-proxies the API and SonarQube UI; sets security headers (CSP, frame-ancestors, referrer policy). | None |
| `backend` | Python (slim, pinned) + FastAPI + Uvicorn (**1 worker**) | Public API for the SPA; provider OAuth flows; in-memory session/token store; analysis lifecycle and retention timers; result normalisation/deduplication; report rendering (HTML/PDF/JSON); SonarQube administration via Web API. | None (memory only) |
| `scanner` | Custom image (pinned base) with the scan-engine worker and every analysis tool | Internal worker API; source acquisition (clone, ZIP extraction, local-directory copy); runs tool adapters sequentially with per-tool timeouts and resource limits; emits progress; returns normalized findings. | Ephemeral `workspaces` volume (wiped) |
| `sonarqube` | `sonarqube:<26.x>-community` (pinned digest) | SonarQube Community Build: receives SonarScanner reports, computes issues/hotspots/metrics, serves its native UI. | `sonarqube_data`, `sonarqube_extensions`, `sonarqube_logs` volumes |
| `postgres` | `postgres:<17.x>` (pinned digest) | Database exclusively for SonarQube. | `postgres_data` volume |

> The backend has **no database of its own** (approved constraint). PostgreSQL is dedicated to SonarQube and the
> backend never connects to it.

### 3.2 Networks

| Network | `internal` | Members | Purpose |
|---|---|---|---|
| `edge` | yes | frontend, backend | SPA → API proxy. |
| `sonar-ui` | yes | frontend, sonarqube | `/sonarqube` reverse proxy. |
| `core` | yes | backend, scanner, sonarqube | Backend ↔ scanner worker API; backend → SonarQube Web API; scanner → SonarQube report upload. |
| `db` | yes | sonarqube, postgres | SonarQube JDBC only. |
| `egress` | no | backend, scanner | Outbound internet: provider APIs (backend); git clone and controlled DB/rules refresh (scanner). |

`sonarqube` and `postgres` have **no outbound internet access**. Only `frontend` publishes a port, bound to
`127.0.0.1:3000`. Internal `internal: true` networks block egress at the Docker level; application-level SSRF
controls (see [SECURITY.md](SECURITY.md)) cover what the `egress` network still allows.

### 3.3 Volumes

| Volume | Mounted in | Lifecycle |
|---|---|---|
| `workspaces` | scanner (rw), backend (rw, `intake/` only) | Per-analysis directories `/{analysis_id}/`; deleted on discard, expiry, failure and at startup (full sweep). |
| `tool_cache` | scanner | Trivy DB, Semgrep rules (if not baked into the image). Contains no user data. |
| `sonarqube_*`, `postgres_data` | sonarqube / postgres | Long-lived platform state (admin config). Analysis data inside them is deleted via the SonarQube Web API — see §8. |
| Local-directory sources | scanner (**read-only** bind mounts) | Operator-configured allowlist, e.g. `/mnt/sources/<alias>`. |

## 4. Component view

### 4.1 Backend modules

```
backend/app/
  api/            # FastAPI routers: analyses, providers, sources, reports, settings, health
  core/           # config, logging (redaction), security middleware (host/origin checks), errors
  sessions/       # in-memory session store (opaque cookie → provider credentials), TTL
  providers/      # SourceProvider adapters: github, azure_devops, git_url, local_dir, zip_upload
  analyses/       # lifecycle state machine, single-slot lock, retention scheduler, scanner client
  findings/       # normalized model, fingerprinting, deduplication, severity mapping, masking
  reporting/      # JSON schema, Jinja2 HTML templates, PDF rendering (network-disabled fetcher)
  sonar/          # SonarQube Web API client: bootstrap, token, project create/delete, issues/hotspots
```

### 4.2 Scanner modules

```
scanner/engine/
  worker_api/     # internal HTTP API (core network only): submit, status, cancel, results, purge
  acquisition/    # git clone (hardened), safe ZIP extraction, local-dir snapshot copy
  executor/       # Executor interface; SequentialExecutor (MVP); ParallelExecutor (future)
  adapters/       # ScannerAdapter implementations: sonarqube, semgrep, trivy, gitleaks, checkov
  sandbox/        # subprocess runner: argv-only, process groups, rlimits, timeouts, env scrubbing
  normalize/      # per-tool parsers → normalized Finding objects
```

### 4.3 Scanner adapter contract

Every tool is integrated through one interface. Adding a tool = adding one adapter module + registering it;
the executor, API, reporting and UI are tool-agnostic (they render whatever adapters declare).

```python
class ScannerAdapter(Protocol):
    id: str                     # "semgrep"
    display_name: str           # "Semgrep CE"
    version: str                # pinned tool version, reported in every result
    categories: set[Category]   # {SAST, SCA, SECRETS, IAC, QUALITY}

    def is_applicable(self, ctx: WorkspaceContext) -> Applicability: ...
    def build_command(self, ctx: WorkspaceContext) -> Command: ...   # argv list, env, cwd, limits
    async def run(self, ctx: WorkspaceContext, progress: ProgressSink,
                  cancel: CancelToken) -> RawResult: ...
    def parse(self, raw: RawResult) -> list[Finding]: ...
    def cleanup(self, ctx: WorkspaceContext) -> None: ...            # e.g. delete Sonar project
```

`Executor.run(plan)` receives an ordered list of adapters. The MVP `SequentialExecutor` runs them one at a time;
a future `ParallelExecutor` can run independent adapters concurrently without changing adapters, because each
adapter writes only under its own `ctx.output_dir/<adapter_id>/` and reports progress through its own sink.

### 4.4 Source provider contract

```python
class SourceProvider(Protocol):
    id: str                                  # "github", "azure_devops", "git_url", "local_dir", "zip_upload"
    requires_auth: bool
    async def list_scopes(...) -> ...        # orgs / projects / repos / branches (backend, read-only APIs)
    def acquisition_spec(self, selection) -> AcquisitionSpec   # what the scanner must fetch, plus an ephemeral credential
```

All providers output an `AcquisitionSpec` (git URL + ref + optional one-shot credential, or ZIP intake path, or
local alias + relative path). The scanner turns it into a **workspace snapshot**. From that point on, every source
type is identical to the scan engine ("all sources feed the same engine").

## 5. Analysis lifecycle

### 5.1 State machine

```
            submit
 (none) ───────────► QUEUED ──► ACQUIRING ──► SCANNING ──► FINALIZING ──► COMPLETED
                        │           │             │             │           PARTIAL (≥1 tool failed/skipped/timed out)
                        │           │             │             │           FAILED  (acquisition failed or all tools failed)
                        └───────────┴─────cancel──┴─────────────┴─────────► CANCELLED
 terminal state ──(60 min TTL or Discard)──► PURGING ──► (gone)
```

Each tool has its own sub-status: `pending | running | succeeded | failed | timed_out | skipped(not applicable) | cancelled`,
with timing, tool version, exit code class and a **sanitized** error summary.

### 5.2 Sequence (happy path)

1. SPA → `POST /api/analyses` with a source selection. The backend checks the **single-slot lock** (409 if busy).
2. Backend builds the `AcquisitionSpec`. For private providers it attaches a short-lived credential.
3. Backend → scanner `POST /jobs` (core network). The credential is used for acquisition and then discarded;
   it is never written to disk, argv, environment of tool processes or logs.
4. Scanner acquires the source into `/workspaces/{id}/src` (read-only for the tools afterwards).
5. Scanner runs the adapters in order: Gitleaks → Semgrep → Trivy → Checkov → SonarScanner. This order runs the
   cheapest tools first and SonarQube (slowest, needs the server) last. The order is configurable.
6. Progress events: scanner → backend (polling the worker status endpoint every ~1 s) → SPA (Server-Sent Events).
7. Scanner returns normalized findings per tool. The backend fetches SonarQube issues/hotspots through the Web API
   after the Compute Engine task finishes, then deduplicates, masks and stores the result **in memory**.
8. Terminal state reached → retention timer starts (60 min). The UI shows a countdown and a **Discard Analysis** button.
9. Expiry or discard → purge: backend memory, scanner workspace, SonarQube project (`api/projects/delete`),
   in-flight exports.

### 5.3 Cancellation

- Backend → scanner `POST /jobs/{id}/cancel`. The scanner sends SIGTERM to the running tool's **process group**,
  then SIGKILL after a grace period. If a SonarQube CE task is pending, it is cancelled through the Web API.
- Remaining tools are marked `cancelled`. The analysis moves to `CANCELLED` and is purged on the normal retention path
  (or immediately if the user discards it).

### 5.4 Failure isolation

- A tool failure (non-zero exit not meaning "findings found", timeout, OOM, parse error) marks **that tool** failed and
  the pipeline continues.
- The final status is `PARTIAL` whenever at least one applicable tool did not succeed. Reports carry an explicit banner
  and a per-tool coverage table.
- Acquisition failure → `FAILED` (nothing to scan).

### 5.5 Restart and recovery

All analysis state is in memory, so a restart of the backend or scanner loses the in-flight analysis by design. On
startup:

- the **scanner** wipes `/workspaces/*`;
- the **backend** deletes every SonarQube project whose key carries the platform prefix (`dsp-`), revokes and
  re-issues its own SonarQube analysis token, and empties `intake/`.

This reconciliation sweep is what guarantees "cleanup after failure recovery".

## 6. Data model (normalized finding)

Design inspired by SARIF 2.1.0, simplified:

| Field | Notes |
|---|---|
| `id` | Platform UUID. |
| `fingerprint` | SHA-256 over (category, normalized rule identity, normalized path, line bucket, masked snippet hash). Used for deduplication. |
| `tool` / `tool_rule_id` / `tool_version` | Origin. Deduplicated findings keep **all** origins (`sources[]`). |
| `category` | `SAST`, `SCA`, `SECRETS`, `IAC`, `QUALITY`. |
| `severity` | Platform scale `critical/high/medium/low/info`, mapped per adapter (mapping table versioned in code). |
| `title`, `description`, `remediation`, `references[]` | Tool-supplied text, **treated as untrusted** (escaped in every renderer). |
| `location` | `path` (workspace-relative, POSIX), `start_line`, `end_line`, optional `snippet` (masked). |
| `cwe[]`, `cve[]`, `owasp[]` | When available; used for cross-tool correlation. |
| `package` | For SCA: ecosystem, name, installed version, fixed version. |
| `suppressed_in_source` | True if the tool reported an inline suppression (`nosemgrep`, `#checkov:skip`, `gitleaks:allow`, `NOSONAR`). |

Deduplication runs in two passes. The **exact** pass collapses identical fingerprints. The **correlated** pass
merges same-file, same-line findings that share a CWE/CVE or a secret rule type, and records them as one finding
with several sources. The UI offers both views: consolidated (deduplicated) and per tool (raw, as each tool
reported).

## 7. Integration details per tool

| Tool | Invocation (indicative) | Output parsed | Notes |
|---|---|---|---|
| Gitleaks | `gitleaks dir` (snapshot) or `gitleaks git` (history, when enabled) with `--config <platform>`, `--redact`, `--no-banner`, JSON report | JSON | Always pass an explicit config so a repository `.gitleaks.toml` cannot weaken detection. |
| Semgrep CE | `semgrep scan --config /opt/rules/... --metrics off --json --disable-version-check` | JSON | Rules vendored from a pinned commit of `semgrep/semgrep-rules` (Semgrep Rules License v1.0, internal use). Optional `--disable-nosem` policy. |
| Trivy | `trivy fs --scanners vuln[,license] --skip-db-update --skip-java-db-update --offline-scan --disable-telemetry --skip-version-check --format json` | JSON | Secret and misconfiguration scanners disabled by default (covered by Gitleaks/Checkov) to save time and reduce duplicates. The DB is refreshed only by an explicit maintenance operation. |
| Checkov | `checkov -d <src> --output json --download-external-modules false --framework ...` (no API key) | JSON | Run with `cwd` outside the repository; explicit `--config-file` so a repository `.checkov.yaml` is ignored. Must not reach the Prisma/Bridgecrew API (verify outbound calls in Phase 03). |
| SonarScanner CLI | `sonar-scanner -Dsonar.host.url=http://sonarqube:9000/sonarqube -Dsonar.projectKey=dsp-<id> -Dproject.settings=<platform file> -Dsonar.working.directory=<ws>/.scannerwork -Dsonar.java.binaries=<empty dir>` with the token passed via the `SONAR_TOKEN` environment variable | Web API (`api/issues/search`, `api/hotspots/search`, `api/measures`) | No build is ever executed. Compiled-language analysis therefore runs with reduced precision (see risks). |

All tools run with `cwd` set to a platform-owned directory (never inside the repository). This prevents implicit
loading of repository-controlled configuration (`trivy.yaml`, `.trivyignore`, `.checkov.yaml`,
`sonar-project.properties`, `.gitleaks.toml`). See THREAT-MODEL T-07.

## 8. SonarQube Community Build specifics

| Topic | Design |
|---|---|
| **One branch per project** | Branch analysis is a commercial-edition feature. Each analysis creates an **ephemeral project** `dsp-<analysisId>` that is deleted afterwards. The selected branch is analysed as that project's main branch. |
| **Authentication** | `sonar.forceAuthentication` stays **true** by default. The backend owns the admin credential (Compose secret) and creates a short-lived analysis token at startup (memory only). Native UI access is decided in ADR-008. |
| **Context path** | `sonar.web.context=/sonarqube` so the UI is reachable through the frontend proxy at `127.0.0.1:3000/sonarqube`. |
| **Telemetry / marketplace** | `SONAR_TELEMETRY_ENABLE=false`; update center disabled; the container has no egress. |
| **Kernel prerequisites** | Embedded Elasticsearch requires host `vm.max_map_count ≥ 524288`, `fs.file-max ≥ 131072`, ≥131072 open file descriptors and ≥8192 threads. On Docker Desktop (WSL2) this is set inside the WSL VM. |
| **Database** | PostgreSQL 15–18 is supported from Community Build 26.8. The plan uses PostgreSQL 17 (final pin in Phase 01). |
| **Data removal** | `api/projects/delete` removes the project logically. Physical erasure is not guaranteed (see SECURITY.md §9). |
| **Language coverage** | Since 26.11, Community Build no longer ships the Ruby, Rust and Scala analyzers or the advanced reliability rules for Java/Python. C/C++ is not part of Community Build. Semgrep partially compensates. Community-maintained plugins are **not** installed (unmaintained third-party code). |

## 9. Provider authentication

Details and justification are in [DECISIONS.md](DECISIONS.md) (ADR-009, ADR-010). Summary:

| Provider | Mechanism | Read-only guarantee | Token storage |
|---|---|---|---|
| GitHub | **GitHub App** (registered by the operator) user-to-server token via web flow with `state` + PKCE. Fallback: fine-grained PAT pasted by the user. | App permissions limited to `Contents: read` + `Metadata: read`. The effective token is the intersection of app and user permissions. | Backend memory, bound to an opaque session cookie. Expires (8 h by default) or on logout/restart. |
| Azure DevOps | **Microsoft Entra ID** app registration, authorization code + PKCE (MSAL), delegated Azure DevOps scope for code read (`vso.code`, resource-prefixed). Fallback: PAT with *Code (Read)*. | Delegated scope is read-only. | Backend memory. |
| Git URL | Anonymous HTTPS (public repositories) in the MVP. Optional one-shot credential entered per analysis. | N/A | Never stored beyond the job. |
| Local directory | Operator-configured read-only bind mounts. | Read-only mount. | N/A |
| ZIP upload | Multipart upload to the backend, streamed to `intake/`, extracted only by the scanner. | N/A | N/A |

The OAuth **client secrets** (GitHub App, Entra app) are deployment secrets provided by the operator via Compose
secrets. They are not user tokens and they are never sent to the browser.

## 10. Frontend architecture

- React + Vite + TypeScript, Tailwind CSS, shadcn/ui (Radix primitives), TanStack Query for server state,
  React Router, `react-i18next` (`en` default, `pt-BR` alternative), Zod for API schema validation.
- Theme: dark by default, light optional, via CSS variables (shadcn tokens). Preferences (`theme`, `language`) are
  stored in `localStorage` only. **No tokens or results in browser storage.**
- Live progress via `EventSource` (SSE) on `/api/analyses/{id}/events`.
- Views: Source selection wizard → Analysis progress (per-tool status, cancel) → Results (consolidated, per tool,
  filters, finding detail) → Export (PDF/HTML/JSON) → Discard. Settings: language, theme.
- Strict CSP: `default-src 'self'`, no inline scripts, `frame-ancestors 'none'`. Untrusted strings are rendered as
  text; `dangerouslySetInnerHTML` is forbidden.

## 11. Resource budget (initial targets, validated in Phase 08)

| Container | CPU limit | Memory limit | Notes |
|---|---|---|---|
| frontend | 0.25 | 64 MiB | Static files. |
| backend | 1.0 | 512 MiB | PDF rendering peaks. |
| scanner | 2.0 | 3 GiB | Semgrep/Checkov/SonarScanner peaks; `pids_limit`, per-tool timeouts. |
| sonarqube | 2.0 | 3 GiB | Web + CE + Elasticsearch JVMs; heap tunable. |
| postgres | 0.5 | 512 MiB | |

Recommended host: **4 vCPU / 8 GiB RAM minimum, 16 GiB comfortable**, 20 GiB free disk. SonarQube dominates the
footprint. This is the main tension with the "lightweight" goal (see risk R-03).

## 12. Deployment views

| Environment | Topology | Access control |
|---|---|---|
| Local | Docker Compose on the workstation; port `127.0.0.1:3000` only. | Loopback binding + Host/Origin validation. |
| VPS | Same Compose file + override; the platform still binds to loopback. | **Mandatory** access layer in front (ADR-015): SSH tunnel, WireGuard, or a TLS reverse proxy with an identity-aware gate. |
| Azure | Linux VM (Docker Engine) with the same Compose file. NSG denies inbound except the access layer. | As VPS, optionally Entra-based (e.g. an OIDC-protecting reverse proxy). |

Managed container services (Azure Container Apps, App Service) are not targeted. SonarQube's Elasticsearch needs
host-level `sysctl` settings that these services generally do not expose. Re-evaluate only if needed.

## 13. Technology and license validation

Validated against official sources on 2026-12-07. The exact versions are pinned in Phase 01.

| Component | License | Compatible with private/proprietary use? | Notes / risks |
|---|---|---|---|
| React, Vite, Tailwind CSS, shadcn/ui, Radix, TanStack Query, react-i18next | MIT | Yes | — |
| TypeScript | Apache-2.0 | Yes | — |
| Python | PSF | Yes | — |
| FastAPI, Pydantic, Uvicorn, HTTPX | MIT / BSD | Yes | Single Uvicorn worker required (in-memory state). |
| MSAL for Python | MIT | Yes | Entra auth code + PKCE. |
| Jinja2 | BSD-3 | Yes | Autoescape on. |
| WeasyPrint | BSD-3 | Yes | Needs Pango/system libs (image size). The URL fetcher must be disabled. |
| nginx (unprivileged image) | BSD-2 | Yes | — |
| PostgreSQL | PostgreSQL License | Yes | 15–18 supported by SonarQube CB ≥ 26.8. |
| SonarQube Community Build | LGPL-3.0 | Yes (used unmodified, as a separate service) | Single branch per project; reduced language set since 26.11; high RAM; ES kernel prerequisites. |
| SonarScanner CLI | LGPL-3.0 | Yes | Bundled JRE; scanner may download analyzers from the server. |
| Semgrep CE engine | LGPL-2.1 | Yes (invoked as a CLI) | Intra-file analysis only (cross-file is commercial). |
| Semgrep-maintained rules | Semgrep Rules License v1.0 | **Internal business use only.** OK for this private platform. **Not** OK if the platform were ever offered as a product/SaaS to third parties. | Re-assess if the commercial model changes. |
| Trivy | Apache-2.0 | Yes | **March 2026 supply-chain compromise** (v0.69.4–0.69.6 and the `latest` Docker tags were malicious; GHSA-69fq-xp46-6x23 / CVE-2026-33634). Pin by checksum/digest, verify signatures, never use `latest`. Vulnerability DB aggregates sources with their own terms (internal use OK). |
| Gitleaks | MIT | Yes | Upstream declared **feature-complete, security patches only** (2026). The successor *Betterleaks* is by the same author. The adapter design allows a swap later (ADR-019). |
| Checkov | Apache-2.0 | Yes | Must run without API key; verify it makes no outbound calls. |
| Docker Engine / Compose | Apache-2.0 | Yes | — |
| Docker Desktop | Proprietary subscription | Free only for organisations with < 250 employees **and** < USD 10M revenue (and personal/education use). | Otherwise use Docker Engine on Linux/WSL2 or a free alternative. Must not become a mandatory paid service. |

### 13.1 References (official)

- SonarQube Community Build — Linux pre-installation (kernel limits): https://docs.sonarsource.com/sonarqube-community-build/server-installation/pre-installation/linux
- SonarQube Community Build — database requirements: https://docs.sonarsource.com/sonarqube-community-build/setup-and-upgrade/installation-requirements/database-requirements
- SonarQube Community Build — telemetry: https://docs.sonarsource.com/sonarqube-community-build/instance-administration/system-functions/telemetry
- SonarQube Community Build — system properties: https://docs.sonarsource.com/sonarqube-community-build/server-installation/system-properties/system-properties
- SonarQube Community Build — languages overview: https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/overview
- SonarQube Community Build — user accounts / forced authentication: https://docs.sonarsource.com/sonarqube-community-build/instance-administration/security/user-accounts
- SonarQube Community Build 26.11 release announcement: https://community.sonarsource.com/t/sonarqube-community-build-26-11-0-134175-released/190946
- Sonar — changes regarding Rust, Ruby, Scala in Community Build: https://community.sonarsource.com/t/changes-in-community-build-regarding-rust-ruby-scala-and-advanced-bugs-in-java-python/189759
- Sonar downloads / edition comparison: https://www.sonarsource.com/downloads/
- Semgrep licensing: https://semgrep.dev/docs/licensing — Rules License: https://semgrep.dev/legal/rules-license
- Semgrep metrics: https://semgrep.dev/docs/metrics/
- Trivy telemetry: https://trivy.dev/docs/dev/guide/advanced/telemetry/ — air-gap: https://trivy.dev/v0.57/docs/advanced/air-gap
- Trivy compromise advisory: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 ; Aqua: https://www.aquasec.com/blog/trivy-supply-chain-attack/ ; Docker: https://www.docker.com/blog/trivy-supply-chain-compromise-what-docker-hub-users-should-know/
- Gitleaks repository (maintenance status): https://github.com/gitleaks/gitleaks
- Checkov CLI reference: https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html
- GitHub — user access tokens for GitHub Apps: https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
- GitHub — authorizing OAuth apps (PKCE, device flow): https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
- Azure DevOps — Entra OAuth: https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/entra-oauth
- Azure DevOps — legacy OAuth deprecation: https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/azure-devops-oauth and https://devblogs.microsoft.com/devops/no-new-azure-devops-oauth-apps/
- Azure DevOps — application access policies: https://learn.microsoft.com/azure/devops/organizations/accounts/change-application-access-policies
- Microsoft Entra — redirect URI restrictions: https://learn.microsoft.com/entra/identity-platform/reply-url
- Docker Desktop license: https://docs.docker.com/subscription/desktop-license/

Items still marked **to verify in Phase 01/03** are listed in [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md) §
"Open verification items".
