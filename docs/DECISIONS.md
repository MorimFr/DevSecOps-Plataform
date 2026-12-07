# Architecture Decision Records

> Format: lightweight ADR. Status values: **Approved** (given by the project owner), **Proposed** (needs
> approval at the Phase 00 gate), **Superseded**. Changing an *Approved* decision requires a new ADR with a
> justification.

| ID | Title | Status |
|---|---|---|
| ADR-001 | Docker Compose with five containers | Approved |
| ADR-002 | No application database; in-memory state; single Uvicorn worker | Approved (constraint) / Proposed (details) |
| ADR-003 | Backend ↔ scanner communication without the Docker socket | Proposed |
| ADR-004 | Source acquisition happens in the scanner container | Proposed |
| ADR-005 | Adapter interfaces for scanners and source providers | Approved (principle) / Proposed (contract) |
| ADR-006 | Normalized finding model and fingerprint deduplication | Proposed |
| ADR-007 | Ephemeral SonarQube project per analysis | Proposed |
| ADR-008 | Native SonarQube UI access | Proposed — **needs owner decision** |
| ADR-009 | GitHub authentication via a GitHub App | Proposed |
| ADR-010 | Azure DevOps authentication via Microsoft Entra ID | Approved (Entra) / Proposed (details) |
| ADR-011 | Report rendering: Jinja2 HTML, WeasyPrint PDF, versioned JSON | Proposed |
| ADR-012 | Frontend container as the single entry point and reverse proxy | Proposed |
| ADR-013 | Offline-first rules and vulnerability databases | Proposed |
| ADR-014 | Version pinning and controlled updates | Approved (principle) / Proposed (procedure) |
| ADR-015 | Remote deployment and access-control layer | Approved (principle) / Proposed (options) |
| ADR-016 | Container runtime and Docker Desktop licensing | Proposed |
| ADR-017 | Retention via in-memory TTL plus a startup reconciliation sweep | Proposed |
| ADR-018 | Tools never load repository-controlled configuration | Proposed |
| ADR-019 | Gitleaks maintenance status and future replacement path | Proposed |
| ADR-020 | Backend tooling and frontend libraries | Proposed |

---

## ADR-001 — Docker Compose with five containers
**Status:** Approved.
**Decision:** `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`, orchestrated by Docker Compose.
**Consequences:** No orchestrator, broker or cache. Portable to any Docker host. Horizontal scaling is out of scope.

## ADR-002 — No application database; in-memory state
**Status:** Constraint approved. Details proposed.
**Context:** The backend must not have its own database (SQLite and Redis are explicitly excluded).
**Decision:**
- Sessions, provider tokens, analysis state and normalized results live in backend process memory.
- Uvicorn runs with **exactly one worker process**. Several workers would split the state.
- Large raw tool outputs stay on the scanner's ephemeral workspace volume, never in a database.
**Consequences:** A restart loses everything (consistent with "no permanent history"). Memory caps the result
size. A finding limit per analysis (default 50,000) protects the backend. No horizontal scaling.

## ADR-003 — Backend ↔ scanner communication without the Docker socket
**Context:** The backend must trigger scans in another container, and the Docker socket is forbidden.
**Options:** (a) `docker exec` through the socket: forbidden. (b) Shared-volume job files with polling: fragile.
(c) A small internal HTTP API in the scanner. (d) A message broker: excluded (no Redis/Celery).
**Decision:** (c). The scanner runs a long-lived worker process exposing an internal HTTP API on the `core`
network only (`/jobs`, `/jobs/{id}`, `/jobs/{id}/cancel`, `/jobs/{id}/results`, `/purge`, `/health`). Requests are
authenticated with a shared random secret (Compose secret) to block lateral calls if another container is
compromised.
**Consequences:** Simple and testable. The scanner is a service, not a one-shot container, so isolation between
analyses comes from per-job workspaces, process groups and wiping, not from fresh containers. A fresh container per
analysis would need the Docker socket or an orchestrator, so it is explicitly rejected for the MVP.

## ADR-004 — Source acquisition in the scanner container
**Context:** Cloning, unzipping and copying untrusted content is the riskiest code path.
**Decision:** The backend handles provider **APIs** (listing orgs/repos/branches) and the OAuth flows. The scanner
performs every **content** operation (git clone, ZIP extraction, local-directory snapshot). ZIP uploads are streamed
by the backend to `workspaces/intake/` without parsing and extracted only by the scanner. For private repositories,
the backend passes a one-shot credential in the job request. The scanner uses it through a `GIT_ASKPASS` helper
reading from an in-memory pipe, never via URL, argv or files, and drops it right after the clone.
**Consequences:** Parser bugs in git/zip cannot reach the long-lived token store. The scanner briefly holds a token
(seconds). That residual risk is accepted.

## ADR-005 — Adapter interfaces
**Decision:** `ScannerAdapter` and `SourceProvider` protocols as in ARCHITECTURE.md §4.3–4.4, plus an `Executor`
abstraction (`SequentialExecutor` now, `ParallelExecutor` later). Adapters declare metadata (categories,
applicability, version) that the UI renders generically.
**Consequences:** A new tool means a new adapter, its parser tests and its image layer. Core, API and UI need no
change.

## ADR-006 — Normalized model and deduplication
**Decision:** SARIF-inspired internal schema (ARCHITECTURE.md §6). Two-pass dedup: an exact fingerprint pass, then
correlation on the same location plus a shared CWE/CVE/secret type. Native JSON outputs are parsed per tool (richer
than SARIF for some tools). A SARIF *export* is a possible later addition.
**Consequences:** Dedup is heuristic. Both the consolidated and the raw per-tool views are kept so nothing is hidden.

## ADR-007 — Ephemeral SonarQube project per analysis
**Context:** Community Build analyses one branch per project, and data must not persist.
**Decision:** Each analysis creates `dsp-<analysisId>` (provisioned via Web API, private visibility), analyses the
selected branch as its main branch, reads issues/hotspots/measures, and deletes the project on discard or expiry
(`api/projects/delete`). The startup sweep deletes any remaining `dsp-*` project.
**Consequences:** No branch comparison or new-code period across analyses (consistent with "no history").

## ADR-008 — Native SonarQube UI access *(owner decision needed)*
**Context:** The platform has no login, but SonarQube's UI requires authentication by default. Forced
authentication is recommended when an instance is publicly reachable.
**Options:**
1. **Anonymous browse:** `sonar.forceAuthentication=false`. Grant *Browse* and *See Source Code* to `Anyone` only on
   `dsp-*` projects through a permission template. Keep *Execute Analysis* and all admin rights away from `Anyone`.
   Reachable only through `127.0.0.1:3000/sonarqube` (or behind the remote access layer).
2. **Generated viewer account:** keep forced authentication. The backend creates a random read-only user at startup
   and shows its credentials in the UI on demand.
3. **No native UI link:** show only the platform's own view of Sonar results.
**Recommendation:** Option 1 for local use. It matches the platform's own trust model: whoever reaches the UI is
already trusted. For remote deployments the access layer (ADR-015) is mandatory anyway. Option 2 is the fallback if
the owner prefers defence in depth.
**Note:** SonarQube's source viewer shows **unmasked** code, including any secret in the scanned files. This is a
documented limitation (SECURITY.md §8).

## ADR-009 — GitHub authentication via a GitHub App
**Context:** OAuth Apps have no read-only scope for private repositories (`repo` grants read/write). Read-only access
is required.
**Decision:** The operator registers a **GitHub App** with repository permissions `Contents: read` and
`Metadata: read` and no other permissions, webhooks disabled. Users authorize it through the **web application flow**
with `state` and PKCE. The callback is `http://127.0.0.1:3000/api/providers/github/callback`. The user access token
is limited to the intersection of app and user permissions, expires after 8 h by default, and is kept only in
memory together with its refresh token. Repository listing uses the installations the user can access (the app must
be installed on the target org/account).
**Fallback:** a fine-grained PAT (read-only contents) pasted by the user, memory only.
**Rejected:** OAuth App (`repo` scope is read/write). Device flow (unnecessary for a browser app; kept as an option
for remote deployments without a stable callback URL).
**Consequences:** A one-time registration step per deployment, documented in the runbook. Org owners may need to
approve the app installation.

## ADR-010 — Azure DevOps authentication via Microsoft Entra ID
**Context:** Azure DevOps OAuth (legacy) has accepted no new app registrations since April 2025 and is scheduled for
removal in 2026. Microsoft recommends Entra ID OAuth.
**Decision:** The operator creates an **Entra ID app registration** (confidential web client) with the delegated
Azure DevOps permission for **Code (read)**. The request scope uses the resource-prefixed form
(`499b84ac-1321-427f-aa17-267ca6975798/vso.code`). The flow is authorization code + PKCE via MSAL Python. The token
cache is in memory and never serialized. The git clone uses `Authorization: Bearer` supplied via `GIT_ASKPASS` or
in-memory `http.extraHeader` configuration passed through environment variables (`GIT_CONFIG_COUNT`), never argv.
**Redirect URI:** Entra allows `http` only for loopback. `http://localhost:3000/...` can be registered in the portal.
`http://127.0.0.1:3000/...` (preferred, matching the UI origin so the session cookie is sent) may need to be added
through the app manifest. **Verify in Phase 04.** Remote deployments require `https`.
**Known limitations:**
- Entra OAuth apps do not natively support **Microsoft Account (MSA)**-backed Azure DevOps organizations. These
  users need the PAT fallback.
- Tenants may require **admin consent** or Conditional Access compliance.
- The ADO organization policy "Third-party application access via OAuth" applies to legacy ADO OAuth apps, not to
  Entra apps (per Microsoft docs). Org policies restricting PAT creation may block the fallback.
- The exact scope string (`vso.code` vs alternatives) is to be confirmed against the current scope reference in
  Phase 04.

## ADR-011 — Report rendering
**Decision:** JSON export uses the platform's own schema (`schemaVersion`), published as JSON Schema. HTML uses
Jinja2 templates with autoescape, inline CSS, no JavaScript and a restrictive CSP `<meta>`. PDF is rendered by
**WeasyPrint** from the same HTML, with a custom `url_fetcher` that **rejects every fetch** (prevents SSRF and local
file reads through report content).
**Alternative kept:** browser "Print to PDF" with print CSS, which needs no server dependency. It is the fallback if
WeasyPrint's image size or system libraries become a problem.

## ADR-012 — Frontend container as the single entry point
**Decision:** `nginx-unprivileged` serves the built SPA and reverse-proxies `/api` → backend and `/sonarqube` →
SonarQube (`sonar.web.context=/sonarqube`). Only this container publishes a port: `127.0.0.1:3000`. Security headers
are set here. SSE needs `proxy_buffering off` on the events route.
**Consequences:** One origin for UI, API and SonarQube, which simplifies cookies, CSP, the remote access layer and
OAuth redirect URIs.

## ADR-013 — Offline-first rules and databases
**Decision:**
- Semgrep rules: vendored from a pinned commit of `semgrep/semgrep-rules` at image build time. Run with
  `--metrics off`. No registry fetch at scan time.
- Gitleaks: built-in default config plus a platform config file. No network.
- Checkov: built-in policies, no API key, `--download-external-modules false`.
- Trivy: vulnerability DB and Java DB stored in `tool_cache`, refreshed only by an explicit **"Update databases"**
  maintenance action (CLI/compose command, optionally a UI action), then scans run with
  `--skip-db-update --skip-java-db-update --offline-scan`. The UI shows the DB age and warns when it is older than
  7 days.
- SonarQube: analyzers ship with the image. Marketplace/update center disabled. No egress.
**Consequences:** Deterministic, private scans. Vulnerability data freshness is the operator's responsibility, and
the UI makes it visible.

## ADR-014 — Version pinning and controlled updates
**Decision:**
- Base images referenced as `name:tag@sha256:digest`.
- Tool binaries downloaded at build time with **SHA-256 verification** against vendor checksums, plus signature
  verification where offered (cosign/sigstore for Trivy).
- Python dependencies locked with hashes (`uv lock` / `--require-hashes`). npm dependencies locked (`package-lock.json`,
  `npm ci`, `ignore-scripts=true` where possible).
- A `versions.lock` / `VERSIONS.md` manifest lists every pinned component.
- Update procedure: read the changelog and advisories → bump in a branch → rebuild → run the full test suite including
  golden-file adapter tests → manual smoke test → approve.
- Never use `latest`. **Trivy 0.69.4, 0.69.5 and 0.69.6** are blocked (March 2026 compromise).
**Consequences:** Manual but auditable updates. An automated update *proposal* tool (e.g. Renovate) can be added
later without auto-merge.

## ADR-015 — Remote deployment and access-control layer
**Decision (principle):** Every non-local deployment keeps the platform bound to loopback inside the host and places
an access-control layer in front. The application itself still has no login.
**Options (to choose in Phase 07):**
1. **SSH local port forwarding**: zero exposed ports, no extra software, free. *Recommended for v1.0.*
2. **WireGuard** VPN on the host: free, needs client setup.
3. **TLS reverse proxy with an identity-aware gate** (e.g. Caddy/nginx + oauth2-proxy with Entra ID/GitHub, or a
   cloud identity proxy). Adds components outside the five-container stack, so it is deployed as a separate host
   service, not part of the app Compose file.
**Azure:** a Linux VM running Docker Engine plus the Compose file, NSG closed except SSH (or VPN). Managed container
platforms are not targeted because SonarQube needs host `sysctl` settings.
**Excluded by constraint:** Tailscale.

## ADR-016 — Container runtime and Docker Desktop licensing
**Decision:** Supported runtimes are Docker Engine + Compose v2 on Linux (VPS/Azure, WSL2) and Docker Desktop
**within its free-use terms** (< 250 employees and < USD 10M revenue, or personal/education). Organizations above the
threshold use Docker Engine inside WSL2 or a free alternative. Docker Desktop is never a hard dependency.
**Note:** On Docker Desktop/WSL2, `vm.max_map_count` must be set in the WSL VM, persisted via `.wslconfig` /
`sysctl.d`. Documented in the runbook.

## ADR-017 — Retention via in-memory TTL plus startup sweep
**Decision:** On reaching a terminal state, the backend schedules a purge at `completed_at + 60 min` (asyncio task,
monotonic clock). Discard triggers the same purge immediately. Purge is **idempotent** and ordered: mark
`PURGING` → block exports → delete the SonarQube project → scanner `/purge` (workspace) → drop the result from
memory. Failures are retried with backoff and caught by the next startup sweep. The startup sweep wipes all
workspaces, `intake/` and all `dsp-*` SonarQube projects.
**Consequences:** No result survives a restart. The 60-minute guarantee holds while the process lives, and the sweep
covers crashes.

## ADR-018 — Tools never load repository-controlled configuration
**Context:** Many tools read config from the scanned directory or the current working directory
(`sonar-project.properties`, `.gitleaks.toml`, `.checkov.yaml`, `trivy.yaml`, `.trivyignore`, `.semgrepignore`).
A hostile repository could disable detection or redirect `sonar.host.url` together with the token to an external
host.
**Decision:** Run every tool with `cwd` set to a platform-owned directory, pass explicit platform config files and
override critical properties on the command line (`sonar.host.url`, `sonar.projectKey`, `project.settings`). Inline
suppressions are reported, not silently honored (`FR-RES-08`; Semgrep `--disable-nosem` is configurable).
`.semgrepignore`/`.gitignore` exclusions are replaced by a platform exclusion list (vendor, `node_modules`, build
output).

## ADR-019 — Gitleaks maintenance status
**Context:** In 2026 the Gitleaks author declared it feature-complete with security patches only, and launched
*Betterleaks* as a drop-in successor.
**Decision:** Keep **Gitleaks** for v1.0 (approved toolset, stable, MIT). Track the decision. In Phase 03, record a
short comparison. Any switch to Betterleaks would be a new ADR, and the adapter interface makes it a contained change.

## ADR-020 — Tooling and libraries
**Backend:** Python 3.13, FastAPI, Pydantic v2, Uvicorn (1 worker), HTTPX, MSAL, Jinja2, WeasyPrint, `uv` for
locking, Ruff (lint/format), mypy, pytest (+ pytest-asyncio, hypothesis).
**Frontend:** Node 24 LTS (build only), Vite, React, TypeScript strict, Tailwind CSS, shadcn/ui, TanStack Query,
React Router, react-i18next, Zod, Vitest, Testing Library, Playwright, ESLint, Prettier.
**Scanner:** Python 3.13 worker (same toolchain), git (pinned, hardened config), the five tools and SonarScanner CLI
with its bundled JRE.
**Consequences:** The repository is a monorepo: `frontend/`, `backend/`, `scanner/`, `deploy/`, `docs/`.
