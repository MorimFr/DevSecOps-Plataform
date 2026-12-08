# Architecture Decision Records

> Status values: **Approved** (by the owner), **Proposed** (needs approval, listed in the final review §7),
> **Proposed — contingent** (only applies if a hypothesis fails), **Superseded**. Changing an Approved decision
> requires a new ADR with a justification.
> Last revision: 2026-12-07 (Phase 01 gate: ADR-025/026 approved. Phase 02 final review: ADR-027 approved,
> ADR-028 approved as option C and implemented, ADR-029 proposed and implemented for review).

| ID | Title | Status |
|---|---|---|
| ADR-001 | Docker Compose with five containers | Approved |
| ADR-002 | No application database; in-memory state; single Uvicorn worker | Approved |
| ADR-003 | Backend ↔ scanner communication over an internal HTTP API (no Docker socket) | Approved (architecture review) |
| ADR-004 | Untrusted content handled only in the scanner | Approved (architecture review) |
| ADR-005 | Adapter interfaces for scanners and providers | Approved |
| ADR-006 | Normalized finding model and deduplication | Approved |
| ADR-007 | Ephemeral, public-within-instance SonarQube project per analysis | **Updated** — Approved via Q-01 |
| ADR-008 | Native SonarQube UI: anonymous read-only access inside the trust boundary | **Updated** — Approved (Q-01), validated against docs |
| ADR-009 | GitHub via a GitHub App (web flow + PKCE) | **Updated** — Approved (architecture review) |
| ADR-010 | Azure DevOps via Microsoft Entra ID, least privilege | **Updated** — Approved (architecture review) |
| ADR-011 | Reports: Jinja2 HTML, WeasyPrint PDF, versioned JSON | Approved |
| ADR-012 | Frontend as the single entry point and reverse proxy | Approved. Fallback port 3001 approved (P-03). SonarQube origin amended by ADR-028 |
| ADR-013 | Offline-first rules and databases | **Updated** — Approved |
| ADR-014 | Version pinning and controlled updates | Approved |
| ADR-015 | Remote access through an SSH tunnel | **Updated** — Approved (Q-04) |
| ADR-016 | Container runtime and Docker Desktop licensing | **Updated** — Approved |
| ADR-017 | Retention: in-memory TTL plus startup sweep | **Updated** — Approved |
| ADR-018 | Tools never load repository-controlled configuration | Approved |
| ADR-019 | Gitleaks maintenance status | Approved |
| ADR-020 | Tooling and libraries | Approved |
| ADR-021 | **Scanner network isolation and backend egress gateway** | **Approved with conditions (P-01)** |
| ADR-022 | **tmpfs for scanner data; SonarQube/PostgreSQL on named volumes; resource targets** | **Approved as revised (P-02)** |
| ADR-023 | **Analysis classification and coverage model** | **Approved** (definitions by the owner; limitations accepted, P-05) |
| ADR-024 | **Request-type and CSRF policy (JSON, upload, OAuth callbacks)** | **NEW — Approved** (correction 1.5) |
| ADR-025 | **Frontend publish network (`public`, non-internal, frontend only)** | **Approved** (Phase 01 gate, 2026-12-07; H-26 pending on native Linux) |
| ADR-026 | **Frontend runtime image: official nginx run as non-root** | **Approved** (Phase 01 gate, 2026-12-07) |
| ADR-027 | **Internal authorization by network identity; worker secret verifier** | **Approved** (Phase 02 final review, 2026-12-07; H-28 kept as a continuously validated hypothesis) |
| ADR-028 | **Separate browser origin for the native SonarQube UI** | **Approved — option C** (`sonar.localhost`, same port; option B only if H-29 fails). Implemented |
| ADR-029 | **Landlock confinement of tool processes (same-UID isolation)** | **Proposed — implemented for review** (Phase 02 final review, 3.3) |

---

## ADR-001 — Docker Compose with five containers
**Decision:** `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`, orchestrated by Docker Compose. No other
runtime container.

## ADR-002 — No application database; in-memory state
**Decision:** Sessions, tokens, analysis state and normalized results live in backend memory. Uvicorn runs with
**one worker**. A finding cap (default 50,000) protects memory. A restart loses everything, by design.

## ADR-003 — Backend ↔ scanner internal HTTP API
**Decision:** The scanner runs a long-lived worker exposing an HTTP API on the `core` network only, authenticated with a
shared random secret (Compose secret). Endpoints: `POST /jobs`, `PUT /jobs/{id}/intake`, `GET /jobs/{id}`,
`POST /jobs/{id}/cancel`, `GET /jobs/{id}/results`, `POST /jobs/{id}/purge`, `POST /purge-all`, `GET /health`.
**Rejected:** Docker socket (forbidden). Shared-volume job files (fragile; tmpfs cannot be shared). Message broker
(excluded).

## ADR-004 — Untrusted content only in the scanner
**Decision:** The backend handles provider APIs and OAuth. The scanner performs every content operation (clone,
ZIP extraction, local copy, tool runs). The backend streams ZIP uploads to the scanner without parsing them. Temporary
credentials (OAuth token for the clone, Git URL credential) travel in the job request body. They are supplied to git
through a `GIT_ASKPASS` helper reading from an in-memory pipe, never through a URL, argv, file or tool environment, and
are discarded once acquisition ends.

## ADR-005 — Adapter interfaces
**Decision:** `ScannerAdapter`, `SourceProvider` and `Executor` protocols (ARCHITECTURE §4.3–4.4). Adapters also
declare `applicability()` and `coverage_plan()` (ADR-023).

## ADR-006 — Normalized model and dedup
**Decision:** SARIF-inspired internal schema. Native JSON parsed per tool. Two-pass dedup (exact fingerprint, then
location + CWE/CVE/secret-type correlation). Both consolidated and per-tool views are kept.

## ADR-007 — Ephemeral SonarQube project per analysis *(updated)*
**Context:** Community Build has no branch analysis. Q-01 requires anonymous read-only viewing, which Community
Build only allows for **public** projects (§ADR-008).
**Decision:** For each analysis the backend creates `dsp-<analysisId>` with visibility **public** and generates a
**project analysis token** scoped to that project. The scanner analyses the selected branch as the project's main
branch. The backend fetches issues, hotspots and measures, then on purge revokes the token and deletes the project.
The startup sweep deletes every `dsp-*` project and platform token. Exact Web API endpoints are validated against the
pinned version (H-09).
**Change from previous version:** visibility was "private". It is now "public", meaning visible to anyone who can reach
this instance, which is only possible inside the trust boundary. The token was a global analysis token; it is now a
per-project token.

## ADR-008 — Native SonarQube UI access *(updated; Q-01 approved and validated)*
**Decision:**
- `sonar.forceAuthentication=false`. Projects `dsp-*` are public. Anonymous users can browse them and see their source
  code **[Confirmed]**.
- **[Confirmed]** Since Community Build 26.10 the "Anyone" group no longer exists. Execute Analysis cannot be granted to
  anonymous users, so anonymous users cannot run analyses. Administration needs the admin account, which only the
  backend holds.
- Default project visibility is set to private for anything not created by the platform (defence in depth). The
  instance only ever contains the current `dsp-*` project.
- The anonymously reachable Web API endpoints listed in the Community Build docs (instance metadata such as
  `api/users/search`, `api/plugins/installed`, `api/qualityprofiles/backup`, `api/system/status`) are accepted because
  SonarQube is reachable only through the frontend proxy on loopback, through the SSH tunnel, or from the scanner on
  `core`.
- SonarQube's own UI shows source code **unmasked** (residual risk RR-2). The platform UI warns about this next to the
  link.
**Validation still required:** H-09 (create a public project and generate/revoke a project token via the API on the
pinned version), and an anonymous-access test matrix in Phase 03.
**Alternative if the owner rejects anonymous access later:** keep forced authentication, and have the backend create a
random read-only user per startup whose credentials are shown on demand.

## ADR-009 — GitHub via a GitHub App *(updated)*
**Decision:** The operator registers a GitHub App with repository permissions **Contents: read** and **Metadata:
read** only. Webhooks are disabled. User-to-server tokens use the **web application flow with `state` and PKCE S256**
**[Confirmed: supported, "strongly recommended"]**. The callback URL is registered exactly as
`http://127.0.0.1:3000/api/providers/github/callback` (up to 10 callback URLs allowed, exact match **[Confirmed]**). That
GitHub accepts an `http` loopback callback for GitHub Apps is **[H-13]**.
- Token permissions are the intersection of app and user **[Confirmed]**. Access token 8 h, refresh token 6 months,
  rotation on refresh **[Confirmed]**. Both are kept in memory only.
- Listing: `GET /user/installations` → `GET /user/installations/{id}/repositories` → branches (Contents read). The app
  must be installed on the target account/org.
- Clone: HTTPS with username `x-access-token` and the token as password, supplied via `GIT_ASKPASS` **[Confirmed for
  app tokens; user tokens shown on the same page]**.
- **Fallback:** fine-grained PAT with `Contents: read`. Organization owners may require approval (default) or block
  fine-grained PATs **[Confirmed]**.
**Rejected:** OAuth App (no read-only scope for private repositories).

## ADR-010 — Azure DevOps via Microsoft Entra ID *(updated)*
**Decision:**
- Entra app registration, **Web** platform (confidential client), authorization code + PKCE via MSAL Python, in-memory
  cache only.
- Delegated Azure DevOps permissions configured on the registration: **`vso.profile`** and **`vso.code`** only.
  **[Confirmed per REST scope sections]:**
  - `vso.profile`: Accounts – List, Profiles – Get, Projects – List.
  - `vso.code`: Repositories – List, Refs – List (code read).
  - `vso.project` is not needed. `user_impersonation` is forbidden (full access).
- Token request scope: `499b84ac-1321-427f-aa17-267ca6975798/.default`. The docs recommend `.default` for "all scopes the
  app is permissioned for", so least privilege is enforced by the registration. Whether the issued token carries only
  those scopes is **[H-12]**.
- Redirect URI `http://127.0.0.1:3000/api/providers/azure-devops/callback` must be added by editing the **app
  manifest** (`replyUrlsWithType`): the portal text box refuses http loopback IP URIs **[Confirmed]**. IPv6 `[::1]` is
  unsupported **[Confirmed]**.
- Git clone with an Entra access token as a bearer header (`http.extraHeader` supplied via `GIT_CONFIG_*` environment
  variables of the git process only) is **[H-11]**. If it fails, Entra is used for browsing only and the clone falls
  back to a PAT.
**Limitations [Confirmed]:**
- Microsoft accounts (MSA) are not natively supported for the Azure DevOps resource; those users must use a PAT.
- Entra OAuth works for Azure DevOps Services only, not Server.
- Conditional Access and MFA apply. Tenant admin consent may be required by tenant policy.
**Unclear in the docs (H-14):** whether the "Third-party application access via OAuth" organization policy affects
Entra apps.
**Fallback:** a PAT with **Code (Read)**, memory only. Organizations may restrict PAT creation (to verify, H-14).
**Rejected:** legacy Azure DevOps OAuth (no new registrations since April 2025, full deprecation in 2026
**[Confirmed]**).

## ADR-011 — Reports
**Decision:** JSON with `schemaVersion` and a published JSON Schema. HTML from Jinja2 (autoescape, inline CSS, no JS,
CSP meta). PDF via WeasyPrint with a deny-all `url_fetcher`. Every report includes the classification, per-tool
statuses, the coverage report and the limitations. Fallback for PDF: browser print CSS.

## ADR-012 — Frontend as the single entry point *(P-03 approved as fallback)*
**Decision:** `nginx-unprivileged` serves the SPA and proxies `/api` → backend and `/sonarqube` → SonarQube. Only
`127.0.0.1:3000` is published.
- **Priority:** SonarQube served at `/sonarqube` via `sonar.web.context=/sonarqube` (env `SONAR_WEB_CONTEXT`). It is a
  documented Community Build system property **[Confirmed]**. Its behaviour behind the proxy is verified in Phase 01
  (H-01).
- **Fallback, approved only if H-01 fails:** the same frontend nginx publishes SonarQube's UI on
  **`127.0.0.1:3001`** (root context).
  - It binds to loopback only, with the same Host allowlist and security headers.
  - Remotely it is reachable only through the SSH tunnel (`-L 3001:127.0.0.1:3001`). It never bypasses the
    remote-access layer.
  - The `compose.remote.yaml` guard covers it.
- **Rejected:** HTML rewriting (`sub_filter`), which is fragile.
- **Amended by ADR-028 (option C, approved 2026-12-07):** the frontend is still the single entry point and still
  publishes only `127.0.0.1:<port>`, but SonarQube is served on its own host, `http://sonar.localhost:<port>/sonarqube/`.
  The platform origin no longer serves `/sonarqube/` (it redirects there). The 3001 fallback is unchanged and still
  applies only if H-01 fails.

## ADR-013 — Offline-first rules and databases *(updated)*
**Decision:**
- Semgrep rules vendored at image build (pinned commit), run with `--metrics off`.
- Gitleaks and Checkov use built-in rules plus platform config. Checkov has no API key, external modules disabled, and
  no helm/kustomize binaries.
- Trivy DB and Java DB live in `tool_cache`. They are refreshed only by the **maintenance action "Update vulnerability
  databases"**: it runs only when no analysis is active, through a gateway window limited to Trivy's documented
  registries (ADR-021). Scans always run with `--skip-db-update --skip-java-db-update --offline-scan`. The UI shows the
  DB age and warns after 7 days.
- Fallback if Trivy does not honour the proxy (H-06): refresh the DB at scanner image build time, so an update means a
  rebuild.
- Telemetry flags are set on every tool, but isolation comes from ADR-021.

## ADR-014 — Version pinning and controlled updates
**Decision:**
- Images referenced as `name:tag@sha256:digest`. Tool binaries verified by SHA-256, plus signatures where offered.
- Python deps hash-locked (`uv`). npm via `npm ci` with lockfile.
- Every pin recorded in `VERSIONS.md`. Updates are a manual reviewed procedure.
- Never use `latest`. Trivy 0.69.4–0.69.6 blocked.

## ADR-015 — Remote access through an SSH tunnel *(updated; Q-04 approved)*
**Decision:**
- Remote hosts (VPS, Azure Linux VM) run the same Compose stack bound to `127.0.0.1:3000`. Users connect with
  `ssh -N -L 3000:127.0.0.1:3000 user@host`. The host firewall/NSG allows inbound SSH only (key-based auth, no
  passwords; Azure Bastion optional).
- The browser origin stays `http://127.0.0.1:3000`, so the Host allowlist, cookies and the OAuth redirect URIs
  (ADR-009/010) work unchanged. No TLS certificate is needed (the tunnel encrypts).
- `compose.remote.yaml` refuses to start unless `DSP_REMOTE_ACCESS=ssh-tunnel` is acknowledged and no service publishes
  a non-loopback port.
**Limitation:** single-user trust model. Everyone who can open the tunnel has full use of the platform (RR-5).
**Future options (new ADR needed):** WireGuard, or an identity-aware reverse proxy.

## ADR-016 — Container runtime *(updated)*
**Decision:** Docker Engine ≥ 26.0 + Compose v2 (Linux, or a WSL2 distro), or Docker Desktop **within its free-use
terms** (< 250 employees and < USD 10M revenue, or personal/education). Docker Desktop is never mandatory.
**Windows notes:**
- Set the WSL2 `memory` high enough for the measured analysis peak (target ≤ 6 GiB). The WSL default is 50 % of host
  RAM.
- WSL swap defaults to 25 % of RAM **[Confirmed]**. Containers are denied swap by `memswap_limit` (H-03). `swap=0` is
  recommended for privacy.
- The `vm.max_map_count` persistence method is H-07.

## ADR-017 — Retention *(updated)*
**Decision:** At the terminal state, schedule a purge at `terminal_at + 60 min` (monotonic clock). Discard purges
immediately. **Cancellation and failure wipe the workspace immediately**, while normalized results stay viewable until
retention ends. Purge order and the startup sweep are as in ARCHITECTURE §5.5. Idempotent, with retries.

## ADR-018 — No repository-controlled tool configuration
**Decision:** Tools run with a platform-owned `cwd`. They get explicit config files and CLI overrides for critical
properties (`sonar.host.url`, `sonar.projectKey`, `project.settings`). Inline suppressions are reported. Platform
exclusion lists replace `.semgrepignore`/`.gitignore`. Network isolation (ADR-021) adds a second barrier against
exfiltration via `sonar.host.url`.

## ADR-019 — Gitleaks maintenance status
**Decision:** Keep Gitleaks for v1.0. Compare with Betterleaks in Phase 03. Any switch needs a new ADR.

## ADR-020 — Tooling and libraries
**Backend/scanner:** Python 3.13, FastAPI, Pydantic v2, Uvicorn (1 worker), HTTPX, MSAL, Jinja2, WeasyPrint, uv, Ruff,
mypy, pytest, hypothesis. The egress gateway uses only the Python standard library (`asyncio`). It adds no new
dependency.
**Frontend:** Node 24 LTS (build only), Vite, React, TypeScript strict, Tailwind CSS, shadcn/ui, TanStack Query, React
Router, react-i18next, Zod, Vitest, Testing Library, Playwright, ESLint, Prettier.

---

## ADR-021 — Scanner network isolation and backend egress gateway *(Approved with conditions — P-01)*

**Owner conditions (binding):**
1. No new containers or architectural dependencies. The gateway is implemented with the Python standard library
   inside the existing backend.
2. **Not a generic proxy.**
   - Only `CONNECT` is accepted.
   - Plain HTTP forwarding and every other method are refused.
   - Only the scanner may connect.
   - Only allowlisted destinations, and only during an open window.
3. **Deny by default with explicitly authorized destinations.**
   - Git hosts come from the operator allowlist `DSP_EGRESS_GIT_HOSTS`. The default is `github.com` and
     `dev.azure.com`. Any other Git host, e.g. for Git URL sources, must be added explicitly.
   - Trivy DB registries come from a fixed list in code.
   - A window authorizes exactly one destination from these lists.
4. **Always closed while scanners run** (`SCANNING`/`FINALIZING`). This invariant is enforced in code and tested.
   **RR-1 condition (2026-12-07):** closing a window is not just refusing new `CONNECT`s. Every tunnel opened during
   the window is **actively terminated** (both sockets closed), and the transition to `SCANNING` is blocked until
   the gateway reports zero open tunnels. Test ST-NET-10.
5. **Negative security and isolation tests:** ST-NET-01…10 must pass before the gateway is used outside tests.

Consequence for Git URL sources (Q-03): a repository on a host that is not in the allowlist is rejected with the
explicit reason `EGRESS_HOST_NOT_ALLOWED`. The operator decides which Git hosts are permitted.

**Context:** The scanner processes hostile content and must not have unrestricted internet access during analyses
(correction 1.2). It still needs outbound HTTPS for (a) cloning remote repositories and (b) controlled vulnerability-DB
updates. It must keep talking to SonarQube. The constraints exclude new containers, the Docker socket and privileged
containers.

**Options evaluated:**

| # | Option | Verdict |
|---|---|---|
| 1 | Scanner on a non-internal network + telemetry flags + application SSRF checks | **Rejected**: not isolation. A compromised tool or a missed flag has full internet access. |
| 2 | Firewall (iptables/nftables) inside the scanner | **Rejected**: needs `NET_ADMIN`, a root process and capability management in a container that runs hostile input. |
| 3 | Attach/detach the scanner's egress network per phase | **Rejected**: needs the Docker socket. |
| 4 | Move acquisition (clone) into the backend; scanner fully offline | **Rejected**: puts git packfile parsing of hostile repositories into the process holding all user tokens (contradicts ADR-004). |
| 5 | Dedicated egress-proxy container (Squid/Smokescreen) | **Rejected for v1.0**: adds a sixth container. |
| 6 | **Scanner only on internal networks + HTTP CONNECT egress gateway inside the backend process, default deny, time-boxed per-purpose windows** | **Chosen** |

**Decision:**
- The scanner joins only `core` (internal). With Docker Engine ≥ 26.0 it has no route out and no external DNS
  **[Confirmed]**.
- The backend runs an asyncio CONNECT proxy listening on `backend:3128`, reachable on `core` only, accepting
  connections only from the scanner (source-address check plus a per-window token in `Proxy-Authorization`).
- Policy: **default deny**. A window is opened by the backend's own state machine, never by the scanner:
  - **Acquisition window:** one `host:443`, the one validated for the current analysis, for ≤ 10 min or until the
    scanner reports acquisition done.
  - **Maintenance window:** Trivy's documented registries only, for ≤ 15 min, when no analysis is active.
  - During `SCANNING`/`FINALIZING` no window can be open (enforced invariant, tested).
- The gateway resolves DNS itself. It rejects non-public addresses (SECURITY §5.5) and connects to the validated IP
  (built-in pinning, defeats DNS rebinding). Only port 443 is allowed. There is no TLS interception. Byte and duration
  caps apply per tunnel. It logs host, port, decision and byte counts only.
- Clients: git `http.proxy` **[H-05]**, Trivy `HTTPS_PROXY` **[H-06]**.

**Consequences:**
- Network-level isolation of the scanner without a new container, socket or privilege. Telemetry flags become
  secondary.
- The backend gains a security-critical module (~300 lines), covered by ≥ 90 % unit coverage and dedicated tests.
- **Residual risk:** during an acquisition window, a compromised git process could send data to the allowed host,
  which for a Git URL source may be attacker-controlled. Only git runs in that window, the workspace holds only the
  repository being cloned, and the window closes, with every tunnel terminated, before any tool runs. Accepted
  with that condition (RR-1, owner decision 2026-12-07).
- The backend keeps direct egress for provider APIs (fixed base URLs). It runs no untrusted content.

**Approval:** granted by the owner on 2026-12-07, subject to the conditions above.

## ADR-022 — tmpfs for scanner data; SonarQube/PostgreSQL on named volumes; resource targets *(Approved as revised — P-02)*

> **Revision 2026-12-07 (owner decision P-02).** This supersedes points 1, 5 and 6 of the original text below:
> - **Scanner** workspace stays on **tmpfs**, with limits and swap protection (`memswap_limit == mem_limit`). Initial
>   size is 1280 MiB, tuned by benchmark.
> - **SonarQube and PostgreSQL use conventional named volumes**, preserving their configuration. Temporary projects
>   are deleted **logically** (Web API), and residual persistence on disk is documented (SECURITY §9, RR-3). The
>   tmpfs option for SonarQube/PostgreSQL is **withdrawn**.
> - **Resource targets** (validated by benchmarks, not yet requirements):
>   - ≤ 3 GiB at rest;
>   - ≤ 6 GiB during analyses;
>   - future deployability on 4 vCPU / 8 GiB;
>   - repositories ≤ 1 GiB.
>
>   No fixed host size (10 GiB / 16 GiB) is required before benchmarks. Initial limits are in ARCHITECTURE §12.
>
> The original text follows for traceability.

**Context:** Correction 1.1: evaluate tmpfs for source code, imports and temporary results; consider memory limits and
large repositories; distinguish logical deletion from physical erasure.

**Facts [Confirmed]:**
- tmpfs usage counts against the container memory limit.
- tmpfs cannot be shared between containers.
- tmpfs pages can be written to swap unless the container has no swap access (`memory-swap == memory`).
- The default tmpfs maximum, if unset, is 50 % of host RAM.

**Decision:**
1. **Scanner workspace on tmpfs** (`/workspaces`, default `size=1536m`, `mode=0700`, owned by the scanner UID). It holds
   the source snapshot, the ZIP intake, raw tool output and scanner work dirs. Scanner `mem_limit` = `memswap_limit` =
   4 GiB.
2. **No backend↔scanner shared volume.** ZIP uploads are streamed through the worker API.
3. **Backend** keeps everything in process memory and uses `/tmp` on tmpfs. `memswap_limit == mem_limit`.
4. **Capacity rule:** snapshots must fit the workspace (≈ 1 GiB of source plus tool output). Larger sources fail
   acquisition with the reason `WORKSPACE_CAPACITY_EXCEEDED`. A disk-backed workspace is **not** offered in the MVP. If
   it is needed later, a new ADR must document its remanence risks.
5. **SonarQube storage (target):** PostgreSQL `PGDATA` and the SonarQube data directory (including Elasticsearch
   indices) on **tmpfs**, with `memswap_limit == mem_limit`. The bootstrap re-creates the admin password, settings and
   permissions on every start, and SonarQube keeps no data between restarts. **[H-02]** feasibility, memory (≤ +1.5 GiB
   total) and cold start (≤ 4 min) are measured in Phase 01.
6. **SonarQube storage (fallback, if H-02 fails):** named volumes. Data is removed by project deletion (logical), with
   the remanence documented in SECURITY §9.
7. `tool_cache` (Trivy DB) stays on a disk volume. It holds no user data.

**Consequences (as revised by P-02):**
- Physical erasure on restart for all user data held in the scanner and backend tmpfs, and no disk writes of source
  code in the scanner.
- SonarQube data (analysed code, issues, snippets) is written to disk volumes. Deletion is logical only (RR-3).
- The memory budget follows the targets in ARCHITECTURE §12. The original "Docker ≥ 10 GiB" consequence is withdrawn.
- Repositories > ~1 GiB are not supported in the MVP.
- Swap and host hibernation/crash dumps remain residual paths (RR-3/RR-7).

## ADR-023 — Analysis classification and coverage model *(Approved — limitations accepted, P-05)*

**Owner decision P-05 (2026-12-07):** the coverage limitations are accepted. The platform must **never simulate
coverage** or present incomplete results as complete analyses.

**Decision:**
- Canonical analysis states, tool statuses and the classification algorithm are those in ARCHITECTURE §5.1, the
  single source used by the backend, UI, exports and tests.
  - `COMPLETED`: every selected and applicable scanner is `SUCCEEDED`.
  - `PARTIAL`: at least one applicable scanner produced valid results, and another is `FAILED`/`TIMED_OUT`/`LIMITED`.
  - `FAILED`: acquisition failed, or all applicable scanners failed, or no valid result was possible (including "no
    applicable scanner").
  - `CANCELLED`: stopped by the user.
  - `NOT_SELECTED` and `NOT_APPLICABLE` never cause `PARTIAL` by themselves.
- Coverage: adapters declare per-content coverage (FULL/REDUCED/UNAVAILABLE) following
  [COVERAGE-MATRIX.md](COVERAGE-MATRIX.md). Any REDUCED/UNAVAILABLE entry for detected content makes the tool `LIMITED`.
- Findings are not failures. Adapters neutralize "findings found" exit codes (e.g. Gitleaks exit code option, Checkov
  `--soft-fail`; exact flags H-15). Validity is decided by parseable output.
- **The `sonar.java.binaries` empty-directory workaround is removed.** Java sources are excluded from SonarQube
  (`sonar.exclusions=**/*.java`, the method the official error message suggests) and reported `UNAVAILABLE`. C#/VB.NET
  are reported `UNAVAILABLE` (SonarScanner CLI does not support them). Kotlin is reported `REDUCED` (no dependency
  binaries). No builds are ever executed.
- Every report shows the classification, the per-tool statuses, the coverage report and the edition limitations
  before the findings, with the statement that automated scanning is not a certification.

## ADR-024 — Request-type and CSRF policy *(NEW — Approved, correction 1.5)*

**Decision:** request guards are applied per route class.

| Route class | Methods | Required |
|---|---|---|
| All `/api/*` | any | `Host` in the allowlist (nginx + FastAPI). No CORS headers ever. `Cache-Control: no-store`. |
| State-changing JSON (`POST/PUT/PATCH/DELETE`, all except below) | write | `Content-Type: application/json`. Custom header `X-DSP-Request: 1`. `Origin` equal to the platform origin. `Sec-Fetch-Site: same-origin` when present. Session cookie (`SameSite=Lax`). |
| **Upload** `POST /api/uploads` | write | **Exception to JSON only:** `Content-Type: multipart/form-data` with exactly one file part. **Still requires** `X-DSP-Request: 1`, a matching `Origin` and `Sec-Fetch-Site: same-origin`. A cross-site HTML form cannot set the custom header, and a cross-site `fetch` with it triggers a CORS preflight that fails. Size caps at nginx (`client_max_body_size 200m`) and in the backend stream. The original filename is ignored for storage. The response is an `upload_id` bound to the session, consumed by a JSON `POST /api/analyses`. |
| **OAuth callbacks** `GET /api/providers/{github,azure-devops}/callback` | read-style GET with side effect | **Exempt from** the custom header and `Origin` checks: this is a top-level navigation from the identity provider, so `Sec-Fetch-Site` is `cross-site`. **Protected by:** Host allowlist. Single-use `state` bound server-side to the pre-auth session (the `SameSite=Lax` cookie is sent on top-level GET). PKCE verifier stored server-side. 10-minute expiry. Exact redirect URI. The only side effect is completing a flow that this session started with a JSON `POST`. Session ID rotated after success. Redirect only to a fixed SPA route (no user-controlled targets). Query string scrubbed from all logs. `Referrer-Policy: no-referrer`. |
| Read endpoints, SSE, export downloads | `GET` | Host allowlist. `Sec-Fetch-Site` ∈ {`same-origin`, `none`} when present. No side effects (GETs never mutate state, except the OAuth callbacks above). |
| Login initiation `POST /api/providers/{p}/login` | write | Same as state-changing JSON (prevents login CSRF), returns the authorization URL. |

---

## ADR-025 — Frontend publish network *(Approved — Phase 01 gate, 2026-12-07)*

**Context:** ARCHITECTURE §3.2 places the frontend only on the internal networks `edge` and `sonar-ui`, and publishes
`127.0.0.1:3000` from it. Tested in Phase 01 (Docker Desktop, Engine 29.7.2, WSL2 kernel 6.18): **a port published by a container
attached only to `internal` networks is not reachable** (connection refused). Docker's `isolated` gateway mode is
also rejected for non-internal networks ("gateway mode 'isolated' can only be used for an internal network"). The
approved topology therefore cannot publish the entry point as written.

**Options evaluated (Phase 01, empirical):**

| # | Option | Inbound publish | Frontend egress (Docker Desktop) | Verdict |
|---|---|---|---|---|
| 1 | Frontend only on internal networks (as approved) | **No** | none | Infeasible |
| 2 | Extra non-internal bridge `public`, frontend only, `enable_ip_masquerade=false` | Yes | **Yes** (Docker Desktop proxies outbound traffic at VM level) | **Proposed** |
| 3 | Same with `gateway_mode_ipv4=routed` | Yes | Yes | No benefit over 2 |
| 4 | Publish from the backend instead | Yes | Backend already has egress | Rejected: contradicts ADR-012 and puts the browser-facing proxy in the token-holding process |

**Decision:** add a sixth **network** (not a container) `public`: non-internal bridge, member **frontend
only**, `com.docker.network.bridge.enable_ip_masquerade=false`. `edge`, `sonar-ui`, `core`, `db` stay internal; the
scanner, SonarQube and PostgreSQL remain without any route out.

**Consequences:**
- The frontend gains an outbound route on Docker Desktop (verified). On native Linux Engine, disabling masquerade is
  expected to prevent outbound NAT **[H-26, unverified]**.
- The frontend's "must never reach the internet" becomes a configuration property (nginx makes no outbound
  connections: fixed upstreams, Docker DNS resolver only, no user-controlled URLs) on Docker Desktop, and a network
  property on Linux if H-26 holds. Residual risk: an RCE in nginx could open outbound connections. The frontend holds
  no secrets and processes only operator requests.
- No new container, dependency or published port. ST-HARD-01 expects `frontend` on `public`, `edge`, `sonar-ui`.

## ADR-026 — Frontend runtime image: official nginx run as non-root *(Approved — Phase 01 gate, 2026-12-07)*

**Context:** ADR-012 names `nginx-unprivileged`. On 2026-12-07 its newest stable build was nginx 1.30.6, which is
affected by CVE-2026-123007, -123633, -121810, -123634, -113425, -125283, -118899 and -120967 (fixed in 1.30.7) and
CVE-2026-132779 (fixed in 1.30.8) [nginx security advisories]. The official `nginx:1.30.8-alpine` image was patched.

**Decision:** use the official `nginx` image, pinned by digest, and run it **unprivileged**: `user:
101:101`, listen on 8080, all writable paths under a `/tmp` tmpfs, read-only root filesystem, `cap_drop: ALL`, image
entrypoint scripts removed. This keeps ADR-012's intent (an unprivileged nginx as single entry point) with a patched
nginx. Switch back to `nginx-unprivileged` when it ships a patched release, if preferred (one line in
`frontend/Dockerfile`).

**Consequences:** the non-root setup is maintained by the platform (nginx.conf, entrypoint) instead of the image
vendor. Verified by ST-HARD-01 (non-root, read-only root, no capabilities).

**Approval (2026-12-07):** the owner approved ADR-025 (public network exclusive to the frontend, loopback publish kept,
Docker Desktop residual egress documented, H-26 still to verify on native Linux) and ADR-026 (official nginx, UID
101, unprivileged, pinned by digest).

## ADR-027 — Internal authorization by network identity; worker secret verifier *(Approved — Phase 02 final review, 2026-12-07)*

> Approved by the owner with H-28 kept as a security hypothesis that is re-validated continuously: ST-NET-11,
> ST-HARD-01 and the worker checks of `make net-check` run at every gate.

**Context:** Phase 01 found that the scanner and SonarQube reach `backend:8000` over `core` and could call the browser
API with forged `Host`, `Origin`, `Sec-Fetch-Site` and `X-DSP-Request` headers (F-03, T-25). The worker secret was
also delivered in the scanner's environment, readable by a process of the same UID if the worker were dumpable
(H-23). The owner asked for an isolation mechanism that does not rely only on client-controlled headers
(corrections 1.2 and 1.3), without a Docker socket, privileged containers or added capabilities.

**Decision:**
1. **Network identity.** Every internal listener authorizes by the TCP peer address. The address is compared with
   the addresses Docker's embedded DNS returns for the allowed Compose service name (`dsp_common.netid.PeerIdentity`:
   10 s cache, rate-limited re-resolution on a miss, fail closed when resolution fails). Headers play no part.

   | Listener | Path | Allowed peer |
   |---|---|---|
   | backend `:8000` | `/api/*`, `/internal/sonar-gate` | `frontend` |
   | backend `:8000` | `/livez` | loopback (container health check) |
   | backend `:8000` | anything else | nobody (404) |
   | backend `:3128` (egress gateway) | `CONNECT` only | `scanner` (plus window token, ADR-021) |
   | scanner `:8080` (worker API) | everything except `/livez` | `backend` **and** the bearer secret |
   | scanner `:8080` | `/livez` | loopback |

2. **No relay through nginx.** The frontend listens only on its `public` network address (rendered at start from
   the single default route). SonarQube, on `sonar-ui`, and the backend, on `edge`, cannot connect to nginx, so no
   container can borrow the frontend's identity. The published port reaches that address.
3. **Worker secret verifier.** The backend holds the bearer secret (`/run/secrets/worker_secret`). The scanner holds
   only its SHA-256 (`/run/secrets/worker_secret_sha256`, derived by `make bootstrap`); the environment carries no
   secret and `scanner.env` is removed. A tool process that reads the verifier cannot authenticate: it would need
   the pre-image, and the worker API also requires the backend's address. The worker stays non-dumpable (ptrace,
   `/proc/1/environ` and `/proc/1/mem` denied to same-UID processes) and tools get a scrubbed environment.

**Why identity by address holds:** every container runs with `cap_drop: ALL` (no `NET_RAW`, no `NET_ADMIN`), so none
can craft packets with another source address or change its own address, and a TCP connection needs the handshake
to complete at the claimed address **[H-28: supported by ST-NET-11 and ST-HARD-01, not formally proven]**.

**Consequences:** depends on Docker's embedded DNS (already required). A recreated container gets a new address;
the cache re-resolves on a miss. A compromise of the frontend container itself still gives API access, as before.
No new component, dependency, capability or port. Tests: ST-NET-11, the worker checks in `make net-check`, the
`secret-probe` scenario of `deploy/tests/engine_check.py`, and the unit tests `test_peers.py`, `test_netid.py`,
`test_api.py` (scanner).

## ADR-028 — Separate browser origin for the native SonarQube UI *(Approved — option C; implemented)*

> Approved by the owner on 2026-12-07 (Phase 02 final review): **option C**. Option B is approved only as the
> fallback if H-29 fails. The context and the options considered are kept below.

**Context:** ADR-012 served SonarQube under `/sonarqube/` on the platform's origin (`http://127.0.0.1:3000`). From
Phase 03, SonarQube renders data derived from untrusted repositories (issue messages, file names, source). A script
running in a SonarQube page, for example through a SonarQube XSS, would run with the platform's origin. It could
then send same-origin `fetch` requests to `/api/*`. Those requests carry the right `Origin` and can set
`X-DSP-Request`, so the ADR-024 guards accept them. It could also read the platform's `localStorage` and any
non-`HttpOnly` cookie. The Phase 02 interim mitigations (a second CSP scoped to `/sonarqube/`, COOP) left residual
risk: CSP path matching is ignored after a redirect, and `localStorage` stayed shared.

**Options considered:**

| # | Option | Isolation | Cost |
|---|---|---|---|
| A | Keep the same origin with the interim mitigations | Partial | None |
| B | SonarQube on a second loopback port (`127.0.0.1:3001`) | Full: a different origin | A second published port and SSH forward |
| C | SonarQube on `sonar.localhost:<port>`, same port, nginx routing by `Host` | Full: a different host, so cookies and storage are separate | `*.localhost` must resolve to loopback in the browser **[H-29]** |

**Decision (option C, as implemented):**
1. **Two virtual hosts, one published port.** nginx renders, from `DSP_PUBLIC_PORT`, a map from the exact `Host`
   header (with its port) to a virtual host: `127.0.0.1:<port>` and `localhost:<port>` → platform,
   `sonar.localhost:<port>` → SonarQube. Any other value, a missing port, another port, or an absolute-form request
   line whose host differs from the `Host` header is refused with 400 by every server (ST-WEB-01). Only
   `127.0.0.1:<port>` is published (ADR-015 unchanged; the SSH tunnel forwards the same single port).
2. **The platform origin never serves SonarQube.** `/sonarqube` and `/sonarqube/*` on the platform answer a fixed
   `302 http://sonar.localhost:<port>/sonarqube/` (no user-controlled part, no open redirect).
3. **The SonarQube origin never serves the platform.** Only `/sonarqube/*` is proxied, behind the fail-closed gate
   (`auth_request`, ADR-027) and read-only rules (GET/HEAD; login, account, admin, token, user and permission paths,
   including their `api/v2` counterparts, are 404 — except `api/users/current`, the anonymous "who am I" call the UI
   needs to start). Everything else, including `/api/*`, `/internal/*` and the SPA, is 404. `sonar.web.context=/sonarqube`
   is unchanged.
4. **Headers on the SonarQube origin:** `Content-Security-Policy: connect-src 'self'; form-action 'self';
   frame-ancestors 'none'; object-src 'none'; base-uri 'self'` (enforced together with SonarQube's own CSP),
   `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy:
   no-referrer`, `X-Content-Type-Options: nosniff`. SonarQube's `Set-Cookie`, COOP and any
   `Access-Control-Allow-*` are hidden; `Cookie`, `Authorization` and `X-DSP-Request` are stripped toward it.
5. **The backend accepts only the platform's `Host` and `Origin`** (ADR-024). `sonar.localhost` is in neither list,
   so a request from the SonarQube origin is refused even if it reached the backend. No CORS header is ever sent.
6. **Links:** `/api/config` returns `sonarqube_url` (`http://sonar.localhost:<port>/sonarqube/`); the SPA links only
   to an `http:` URL whose host is `sonar.localhost`. Project links (Phase 03) use
   `Settings.sonar_project_url(id)`, which validates the analysis id and builds
   `http://sonar.localhost:<port>/sonarqube/dashboard?id=dsp-<id>`.

**Validation:** `make net-check` (vhost separation, Host and absolute-form refusals, headers, no CORS, no cookies),
`make test-gate` (gate sampled on the SonarQube origin, port override), backend unit tests (`test_config.py`,
`test_guards.py`, `test_api.py`), and `make test-browser`: H-29 and the browser-side separation (cookies,
`localStorage`, `fetch` in both directions, framing, COOP opener) in Chromium (Edge) and Firefox. Results:
PHASE-02-IMPLEMENTATION-REPORT.md.

**Consequences:** the operator opens SonarQube at `http://sonar.localhost:<port>/sonarqube/`; the remote SSH
tunnel is unchanged because the port is the same. If a supported browser does not resolve `*.localhost` to the
loopback (H-29 fails), option B is used: SonarQube on `127.0.0.1:3001`, an additional loopback publish and SSH
forward, same headers.

## ADR-029 — Landlock confinement of tool processes *(Proposed — implemented for review)*

**Context:** every tool process runs under the worker's UID: `cap_drop: ALL` and no privileged container forbid a
second UID, `setuid` helpers or namespaces. Process groups, file modes and `PR_SET_DUMPABLE` do not separate
processes of the same UID (Phase 02 final review, 3.3): a tool could write to the snapshot, to another tool's
output, to other jobs' workspaces, signal the worker, or connect to the worker API on loopback.

**Decision (implemented):** each tool is started through a small standard-library launcher
(`scanner/engine/sandbox/confine.py`, `python -I -S`) that applies a **Landlock** ruleset to itself and then
`exec`s `prlimit` and the tool. Landlock is an unprivileged Linux security module: a process restricts itself
irreversibly and every descendant inherits the domain (https://docs.kernel.org/userspace-api/landlock.html).
- **Filesystem (allow-list):** read+execute on system paths; read-only on the snapshot and the engine code;
  read-write on the tool's own `out`, `work`, `home` and `tmp` directories only; a few device files. Nothing on
  other jobs, uploads, `/run/secrets`, `/tmp` or other tools' directories. No `REFER` on the snapshot (no hard
  link or move out of it), no FIFO/socket/device creation anywhere.
- **Network (ABI ≥ 4):** TCP `connect`/`bind` denied except the ports the adapter declares (the egress gateway for
  the acquisition probe). The worker API on `:8080` is unreachable from a tool.
- **Scopes (ABI ≥ 6):** no signal to, and no abstract UNIX socket of, a process outside the domain (the worker).
  Ptrace, hence `/proc/<worker>/mem|environ|fd`, is always denied toward a less restricted process.
- **Fail closed:** below ABI 3 (truncate right), or if any rule cannot be added, the launcher exits 125 and the
  tool never runs; the worker logs an error at start.
- **Not covered by Landlock (residual, mitigated):** `chmod`/`chown`/`utimes`/xattrs on readable files — the worker
  records the snapshot's manifest and, after every tool, restores changed permission bits and fails the tool if
  anything changed (its output is discarded); UDP — the scanner network has no route out and DNS answers only
  service names; listing `/proc/<pid>/fd` of a dumpable process — the worker is non-dumpable.

**Requirements:** Linux ≥ 6.2 for ABI 3 (the minimum accepted), ≥ 6.7 for TCP rules (ABI 4) and ≥ 6.12 for the
signal scope (ABI 6). Docker Desktop's WSL2 kernel 6.18.58 offers ABI 7 (measured in the Phase 02 consolidated run); on other hosts
the scanner logs the ABI at start and reports it as `sandbox_abi` in its health **[H-30: ABI ≥ 6 on every supported
host]**. No capability, privilege, dependency or container is added; the
default Docker seccomp profile allows the Landlock system calls.

**Tests:** `scanner/tests/test_isolation.py` (in-process rulesets in forked children, the `isolation-probe`,
`symlink-output` and `orphan-hang` scenarios against real subprocesses), the isolation section of
`deploy/tests/engine_check.py`.
