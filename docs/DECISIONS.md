# Architecture Decision Records

> Status values: **Approved** (by the owner), **Proposed** (needs approval, listed in the final review §7),
> **Proposed — contingent** (only applies if a hypothesis fails), **Superseded**. Changing an Approved decision
> requires a new ADR with a justification.
> Last revision: 2026-12-07 (Phase 01 gate: ADR-025/026 approved. Phase 02 final review: ADR-027 approved,
> ADR-028 approved as option C and implemented, ADR-029 approved at the Phase 02 gate and amended in Phase 03).
> Phase 03 (2026-12-08): ADR-030, ADR-031 and ADR-032 proposed. Phase 04 (2026-12-08): ADR-033 proposed; ADR-034 approved by the owner (project CI).
> Phase 04 gate (2026-12-08, owner's Phase 05 & 06 brief): ADR-030 approved as option C; ADR-031, ADR-032 and
> ADR-033 approved as proposed.
> Phase 05 (2026-12-08): ADR-035 proposed (reporting engine); revised 2026-12-09 (PDF child residual risks
> RR-10…RR-12, hypotheses H-34 and H-35; item 1 states that it revises ADR-011's JSON field name).
> Phase 05 gate (2026-12-09, PR #2 merged 2026-12-10): ADR-035 approved as proposed. RR-10 is not accepted as it
> is: ADR-035 options 2, 3 and 5 are to be implemented in Phase 07 with their own ADR and tests, not applied yet.
> Retention: the owner decided on 2026-12-09 that it fails closed at the expiry; this is to be implemented on the
> Phase 06 branch under a new ADR-036 and is not implemented yet.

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
| ADR-011 | Reports: Jinja2 HTML, WeasyPrint PDF, versioned JSON | Approved. JSON field name revised by ADR-035 item 1 (`schema_version`) |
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
| ADR-029 | **Landlock confinement of tool processes (same-UID isolation)** | **Approved** (Phase 02 gate, 2026-12-08). Amended in Phase 03 (owner instruction): minimum ABI 6, guard covers times and xattrs, analysis stopped when the snapshot cannot be restored |
| ADR-030 | **SonarJS (JavaScript, TypeScript, CSS) under the tool sandbox** | Approved (owner, 2026-12-08): **option C**, SonarJS stays off and the gap is reported |
| ADR-031 | **Trivy Java index DB not fetched; Java archives skipped** | Approved (owner, 2026-12-08; narrows ADR-013) |
| ADR-032 | **Phase 03 normalization and tool-execution details** | Approved (owner, 2026-12-08; refines ARCHITECTURE §6–8) |
| ADR-033 | **Phase 04 source-provider and session details** | Approved (owner, 2026-12-08; refines ARCHITECTURE §4.4, §10 and SECURITY §4–5) |
| ADR-034 | **Project CI on GitHub Actions (revises Q-07 / NFR-MNT-07)** | **Approved** (owner, 2026-12-08) |
| ADR-035 | **Phase 05 reporting-engine details** | Approved (owner, 2026-12-09; refines ARCHITECTURE §4.1, §5.5 and §12; item 1 revises ADR-011's JSON field name) |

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
**Phase 03 comparison (note; the decision is unchanged):** Betterleaks is an MIT-licensed secrets scanner announced on
2026-03-19 by Zach Rice, the original author of Gitleaks, sponsored by Aikido Security. It is presented as a drop-in
replacement (same CLI shape, reads `.gitleaks.toml` automatically) with faster scanning and new detection features
([Help Net Security, 2026-03-19](https://www.helpnetsecurity.com/2026/03/19/betterleaks-open-source-secrets-scanner/);
[Aikido blog](https://www.aikido.dev/blog/betterleaks-gitleaks-successor);
[Homebrew formula](https://formulae.brew.sh/formula/betterleaks)). It was **not installed or run** here. Gitleaks 8.30.1
stays: it is pinned and checksum-verified, its flags (`--redact`, `--no-banner`, exit codes, `--max-target-megabytes`)
are covered by the adapter's tests, and the Phase 03 detection evidence was produced with it. Two points matter for a
future switch: Betterleaks' automatic reading of repository configuration would need the same ADR-018 neutralisation
as Gitleaks, and a young project's release cadence and maintainership must be assessed. A switch needs a new ADR, a
pinned and verified binary, and the Phase 03 detection checks rerun.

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

## ADR-029 — Landlock confinement of tool processes *(Approved — Phase 02 gate, 2026-12-08; amended in Phase 03)*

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

**Amendment (Phase 03 preliminary corrections, owner instruction, 2026-12-08).** It replaces the statements above
where they differ:
- **Minimum ABI 6** for any analysis of untrusted code (it was 3). Below 6 the worker refuses every job
  (`503 SANDBOX_UNAVAILABLE`, nothing is acquired), the launcher still exits 125, and `make preflight` blocks.
  Isolation is never reduced to fit a kernel or a tool. ABI 6 is Linux ≥ 6.12
  (https://docs.kernel.org/userspace-api/landlock.html, "Previous limitations"). The worker's health reports
  `sandbox_abi` and `sandbox_min_abi`.
- **Snapshot guard** (`scanner/engine/sandbox/snapshot.py`): the manifest records type, permission bits, owner,
  size, inode, modification time, change time and `user.*` extended attributes. After every tool the worker
  restores permission bits (parents first), extended attributes and modification times, then compares again.
  The change time cannot be set from user space and serves as tamper evidence (a change undone by the tool
  itself). Any change fails the tool and discards its output.
- **Unrestorable snapshot stops the analysis:** an entry added, removed, replaced or resized, a failed repair
  or an unreadable snapshot means its integrity cannot be proven. The executor runs no further tool (each
  becomes `FAILED`, "not run: snapshot integrity lost") and the job ends `FAILED` with
  `SNAPSHOT_INTEGRITY_LOST`.
- Regression tests: `scanner/tests/test_isolation.py` (`test_snapshot_guard_*`, the `isolation-probe` scenario
  now also changes times and attributes), `scanner/tests/test_jobs.py` (refusal below ABI 6, lost integrity
  fails the job), `deploy/tests/engine_check.py` (isolation section).

## ADR-030 — SonarJS (JavaScript, TypeScript, CSS) under the tool sandbox *(Approved — option C, owner, 2026-12-08)*

**Context:** SonarQube's JavaScript/TypeScript/CSS analyzer (SonarJS) runs its rules in a Node.js "bridge server" that
the scanner starts as a child process; the bridge **listens on a local TCP port** and the analyzer talks to it over
HTTP. Every tool process runs under the ADR-029 Landlock ruleset, which handles TCP bind and grants no bind port. In
the Phase 03 trial the bridge could not bind and SonarScanner failed the whole analysis. The owner's instruction is
explicit: isolation is not reduced to fit an incompatible tool.
**Options:**
- **A — allow bind on one fixed port for the SonarQube tool.** Smallest change, but it weakens the ruleset of the
  process that reads the untrusted snapshot (any code path in SonarScanner or its plugins could listen on that port).
- **B — confined bridge.** The worker starts the SonarJS bridge itself as a **separate** confined process: read-only
  snapshot, its own temp directory, bind and connect on one fixed loopback port only, no other network. SonarScanner
  keeps its current ruleset plus `connect` to that one port, and is told to use the existing process (SonarJS reads
  `SONARJS_EXISTING_NODE_PROCESS_PORT`; exact behaviour on the pinned plugin is **H-31**). The bridge is killed and its
  directory wiped with the tool. A Node.js runtime must be added to the scanner image (pinned, checksum-verified).
- **C — keep SonarJS off (implemented).** The adapter points SonarJS at file suffixes that never occur, so the scanner
  never starts the bridge; JavaScript, TypeScript and CSS are reported **UNAVAILABLE** for SonarQube ("SonarJS needs a
  Node.js bridge server listening on a TCP port; tool sandboxes deny bind"). Semgrep CE still covers JavaScript and
  TypeScript (FULL), so they are not a SAST gap, but SonarQube's quality rules for them are missing and every
  analysis with such files is at best `PARTIAL`.
**Recommendation:** B, after H-31 is verified, as a separate change with its own negative tests (bind outside the
port refused, the bridge cannot read outside the snapshot, connect from other tools to the port refused). Until the
owner decides, C stays: the coverage report states the gap.
**Decision (owner, 2026-12-08): option C.** SonarJS stays disabled under the current sandbox restrictions.
JavaScript, TypeScript and CSS remain reported as `UNAVAILABLE` for SonarQube in the coverage report and in every
export. The Landlock ruleset is never weakened to enable it. Options A and B are not pursued, so H-31 is not
tested; reopening the question needs a new ADR.

## ADR-031 — Trivy Java index DB not fetched; Java archives skipped *(Approved — owner, 2026-12-08; narrows ADR-013)*

**Context:** ADR-013 lists the Trivy DB **and** the Java DB in `tool_cache`. Trivy uses the Java index DB only to
identify JAR/WAR/EAR files by checksum; it is a second large OCI artifact. COVERAGE-MATRIX §5 already marks vendored
binaries (JAR/WAR, Go binaries) **UNAVAILABLE**: the platform analyses sources and lockfiles, not build outputs.
**Decision (approved as proposed by the owner, 2026-12-08):**
- The maintenance window fetches only `trivy-db:2` (`mirror.gcr.io`, then `ghcr.io`). The Java DB is not fetched.
- Scans pass `--skip-java-db-update` and `--skip-files **/*.jar,**/*.war,**/*.ear`, so Trivy never needs the Java DB
  and never tries to reach a network for it; detected archives are reported as `java-archives: UNAVAILABLE`.
- Adding the Java DB later is a change to the fetcher and the coverage table only (same window, same validation); it
  needs a new ADR revision and a disk/memory measurement.
**Consequence:** the approved behaviour of ADR-013 is narrowed (one artifact instead of two). Coverage is unchanged
relative to COVERAGE-MATRIX §5, and the gap is always reported.

## ADR-032 — Phase 03 normalization and tool-execution details *(Approved — owner, 2026-12-08)*

Choices made while implementing ARCHITECTURE §6–8 that refine what the approved documents say. None adds a
component, a dependency, a privilege or a data flow outside the threat model.
1. **Fingerprint without a snippet.** Fingerprint = SHA-256(category, kind, tool, tool rule, workspace path, start
   line, package). ARCHITECTURE §6 named a "line bucket" and a "masked snippet hash": the platform stores no snippet at
   all (adapters never copy matched text), so there is nothing to hash. The tool is part of the fingerprint, so
   cross-tool duplicates are merged only by the conservative correlation pass (same path and start line, same kind
   and category, different tools, shared CWE/CVE or both secrets), never by accident.
2. **Kinds stay distinct.** `VULNERABILITY`, `SECURITY_HOTSPOT` (to review, not confirmed), `BUG`, `CODE_SMELL`,
   `SECRET`, `MISCONFIGURATION`, `VULNERABLE_DEPENDENCY`, `LICENSE`. SonarQube Community Build 26.x reports rules it
   formerly raised as hotspots as vulnerabilities (rule tag `former-hotspot`): the platform keeps the tool's type and
   says so in the description.
3. **SonarQube token lifetime.** The project analysis token is created right before `SCANNING`, passed to the
   scanner in the body of `POST /jobs/{id}/scan` (backend → worker, `core` network, ADR-027) and to SonarScanner in its
   environment (`SONAR_TOKEN`), never in argv, a file or a log. The backend **revokes it as soon as the scan ends**
   (before results are fetched), not at purge; the purge still confirms that no `dsp-*` token remains.
4. **Per-tool address-space limits.** `RLIMIT_AS` is set per tool (Gitleaks 6 GiB, Semgrep 16 GiB with `--jobs 1`,
   Trivy 8 GiB, Checkov 6 GiB, SonarScanner 8 GiB): Go and JVM runtimes reserve address space they never touch and
   fail below these values. The real memory bound is the scanner's cgroup limit (`mem_limit == memswap_limit`), under
   which the OOM killer prefers the tool process. `RLIMIT_FSIZE` defaults to the worker's output cap (64 MiB) for
   every tool except SonarScanner (256 MiB): it downloads the analyzers it needs into the job's tmpfs home, and the
   pinned SonarJS plugin (128.5 MB) is fetched whenever YAML or HTML is present, even with the JavaScript sensor off
   (ADR-030). The 64 MiB limit made SonarScanner exit 3 ("File too large") in the Phase 03 run. Files still land only
   in the job's tmpfs, so the tmpfs size and the container limit stay the bound.
5. **Maintenance API.** `GET /api/maintenance/vulnerability-db` (DB version, age, staleness; last update) and
   `POST /api/maintenance/vulnerability-db` (202, rate-limited 2/min; refused while an analysis is active; no analysis
   starts while it runs). The worker side is `GET /vulndb` and `POST /vulndb/update` on the internal API.
6. **Semgrep and Gitleaks inline suppressions.** `--disable-nosem` makes Semgrep report every finding; the adapter
   marks findings on (or right after) a `nosemgrep` line as `suppressed_in_source`. Gitleaks has no option to ignore
   `gitleaks:allow`; those lines are counted in the inventory and reported as `REDUCED` coverage. Checkov honours
   `#checkov:skip` and lists the skipped checks in its JSON report, which the adapter reports as
   `suppressed_in_source`. Checkov runs without `--quiet`, because quiet mode drops skipped checks and parsing errors
   from the JSON report.
7. **Trivy DB fetched by a platform fetcher, not by Trivy (H-06 superseded).** The maintenance action runs a
   standard-library fetcher (`scanner/engine/vulndb_fetch.py`) as a confined tool process: Landlock read-write on its
   staging and temporary directories only, TCP connect to the gateway port only. It opens one `CONNECT` tunnel per
   request through the gateway with the window token. It refuses on its own any host outside the three Trivy
   registries, redirects included, and never forwards a registry credential to another host. It pulls the OCI
   artifact `trivy-db:2` from `mirror.gcr.io`, then `ghcr.io`, Trivy's own order. It verifies the layer against the
   manifest digest and size, and extracts only `trivy.db` and `metadata.json` as regular files with size caps. The
   worker re-validates the files (bolt magic, schema 2) and promotes them by rename. Running Trivy itself for the
   download would give the full Trivy binary network access and write access to the cache, and would put the window
   token in a proxy URL in its environment. The fetcher is about 280 lines and is unit-tested (`test_vulndb.py`).
   H-06 (Trivy honours `HTTPS_PROXY`) is therefore not tested. ADR-013's build-time fallback is not needed: the
   fetch works end to end in `make test-tools`. When the fetched digest equals the current one, the existing version
   is kept: `downloaded_at` stays the time of the first download of that artifact, and the DB age, the staleness
   warning and the date shown with the results come from the DB's own `updated_at`.

## ADR-033 — Phase 04 source-provider and session details *(Approved — owner, 2026-12-08)*

Choices made while implementing the Phase 04 source providers (ARCHITECTURE §4.4 and §10, SECURITY §4–5) that refine
what the approved documents say. None adds a container, a privilege, a network or a data flow outside the threat
model. Item 9 adds the library approved by ADR-010 and ADR-020 (MSAL) and the packages it requires.

1. **ZIP ratio floor.** The 100:1 ratio (Q-05) applies to the whole archive (bytes written ÷ archive size) and to each
   entry once that entry has produced more than 1 MiB (`RATIO_FLOOR_BYTES`). Small, repetitive files (generated
   tables, padding, minified data) can exceed 100:1 and be harmless; a per-entry check from the first byte would reject
   ordinary archives. The 1 GiB total, the 100 000 entries and the whole-archive ratio still bound every expansion, and
   extracted bytes are counted while they are written, never taken from the sizes the archive declares (ST-ZIP-03/04).
2. **Browser session.** Cookie `dsp_session`: a 256-bit ID from the OS CSPRNG, `HttpOnly; SameSite=Lax; Path=/`,
   without `Secure` because the origin is plain http on loopback (ADR-015). Expiry after 8 h idle or 24 h in total; at
   most 32 sessions, the least recently used evicted first. Sessions live in memory only: a backend restart drops every
   session and every provider token. Every JSON write and the upload require a session (`SESSION_REQUIRED`), except
   creating and deleting it (`POST`/`DELETE /api/session`, rate-limited). With the custom header and the Origin check
   (ADR-024), this binds provider tokens, uploads (at most 8 pending per session, usable only by the session that made
   them) and analysis requests to one browser. The ID is rotated after every successful OAuth callback.
3. **OAuth callback.** `state` is single use, expires after 10 minutes (at most 4 pending flows per session) and is
   accepted only from the session that started the flow; both providers use PKCE S256. A callback consumes every
   `state` value it carries, valid or not. It never renders provider data: it answers `303` to a fixed route of the UI
   (`/#/sources?provider=<id>&result=connected`, or `&error=<CODE>` with the code from a fixed pattern), so `code` and
   `state` reach neither the page nor a `Referer`. Login is refused unless the request's Host is the canonical
   `127.0.0.1:<port>` (`CANONICAL_ORIGIN_REQUIRED`): the redirect URIs are registered for that host, and a flow started
   from `localhost` would return without its cookie.
4. **Entra response mode.** MSAL runs with `response_mode=query`, so the callback is a top-level `GET` that carries the
   `SameSite=Lax` cookie. `form_post`, which MSAL recommends, is a cross-site `POST` from `login.microsoftonline.com`:
   a `Lax` cookie does not accompany it, so the session binding of item 3 could not work, and the callback would need a
   CSRF exception. MSAL's warning about this is filtered for this one message (module filter and pytest setting). The
   authorization code travels once in a URL to the loopback listener, as with GitHub. It is single use, bound to the
   PKCE verifier and never logged: the backend logs no query string (SECURITY §7).
5. **Provider API path and allowlist.** The backend calls the provider APIs directly over its `egress` network
   (ARCHITECTURE §3.2 and §9), not through the scanner's gateway. It uses a standard-library HTTPS client that checks
   every request against a fixed `(method, host, path)` list before connecting: `GET` on the listed GitHub and Azure
   DevOps API paths, `POST` only to the two token endpoints. The client follows no redirect, takes no proxy from the
   environment, verifies certificates and bounds size and time (ST-PRV-01/02). MSAL receives that client as its
   `http_client`, so the Entra flow cannot reach another host or method either. Configured this way, MSAL makes two
   calls: the OpenID configuration and the token endpoint (verified with the real MSAL in `test_providers.py`).
6. **Disconnect forgets, it does not revoke.** Disconnecting, deleting the session or its expiry drops the tokens from
   memory and from the redacting logger. The platform does not revoke them at the provider. GitHub revokes a single
   token only through `DELETE /applications/{client_id}/token` with the client secret
   ([GitHub Docs](https://docs.github.com/en/rest/apps/oauth-applications)), a write call that the read-only
   allowlist excludes by design. Microsoft Graph's `revokeSignInSessions` revokes every refresh token of the user, not
   one application's, and needs an extra permission; it does not cancel access tokens already issued
   ([Microsoft Learn](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0)). A
   forgotten token therefore stays valid at the provider until it expires (GitHub user access token 8 h, Entra
   access token about 1 h, refresh tokens longer), but no copy of it exists anywhere in the platform. Users can revoke
   the authorization in their GitHub settings or their Microsoft account. Registered as RR-9.
7. **Clone size limit.** The clone runs with `RLIMIT_FSIZE` at twice the workspace quota and a watchdog that kills it
   as soon as the snapshot plus the git directory exceed the quota; the size is checked again at the end
   (`WORKSPACE_CAPACITY_EXCEEDED`). git writes a received pack as one file, which can briefly pass the quota before the
   watchdog sees it; the tmpfs size remains the hard limit. A history clone uses `--depth 500` (Q-02) and a truncated
   history is reported as such.
8. **Gitleaks history and attributes.** `gitleaks git` runs `git log -p`. A repository `.gitattributes` could mark
   files `binary` or `-diff` to hide their content from the diff. The history scan sets `GIT_ATTR_SOURCE` to the
   empty tree, with an empty work tree and index, so only the platform's git configuration applies.
9. **Dependencies.** Backend: `msal` 1.39.0 (MIT; ADR-010/ADR-020) and the packages it requires: `requests`,
   `urllib3`, `certifi`, `charset-normalizer`, `pyjwt`, `cryptography`, `cffi`, `pycparser` (VERSIONS.md). MSAL never
   sends a request through `requests` here (item 5). Scanner: git, pinned as the Debian trixie package
   `1:2.47.3-0+deb13u1`. It runs only as a confined process (SECURITY §5.2).
10. **Local sources.** Directories are exposed only through an operator-written overlay
    (`deploy/compose.local-sources.yaml`, from the committed example) as read-only binds under `/mnt/sources/<alias>`.
    The platform mounts nothing by default. The test overlay mounts one committed synthetic fixture. The scanner lists
    the aliases (`GET /local-sources`), and the user chooses an alias and a relative path, never a host path.

## ADR-034 — Project CI on GitHub Actions *(Approved by the owner — 2026-12-08)*

**Context.** Q-07 and NFR-MNT-07 kept all validation local and deferred the project's own CI/CD (Phase 08). The owner
approved revising them on 2026-12-08 so that every pull request is validated by GitHub Actions, and the heavy test
groups can run on disposable runners instead of the shared development host. REQUIREMENTS §5 is unchanged: GitHub
Actions is **never the platform's analysis engine**. It validates this repository only.

**Decision.**

1. **Fast CI** (`.github/workflows/ci.yml`, on `pull_request`): `deploy/scripts/check.sh`, the same entry point as
   `make check` (Compose config, Hadolint, ShellCheck, Ruff, `mypy --strict`, pytest with the coverage floors, tsc
   strict + Vite build, `nginx -t`, secrets guard), and a Gitleaks scan of the whole git history. Gitleaks is the
   version pinned in VERSIONS.md (8.30.1, SHA-256 verified). `.gitleaks.toml` extends the default rules and allowlists
   only four exact synthetic values used by the tests, never a path or a rule.
2. **Heavy tests** (`.github/workflows/heavy-tests.yml`, `workflow_dispatch` only), one group or `all`: `sec`
   (harden-check, net-check, swap-check, measure), `int` (engine_check), `tools` (tools_check), `sources`
   (sources_check, Phase 04) and `gate` (gate_check on a fresh `dspgate` project). Each group runs on its own fresh
   runner (`ubuntu-24.04`), builds the images from the dispatched commit, generates synthetic secrets with bootstrap,
   and uploads redacted diagnostics (container state and logs, OOM kills) for 7 days.
3. **Stay local:** `test-browser`, which needs the installed Chromium-based and Firefox browsers (H-27, H-29); `test-perf`,
   whose budgets (PT-01…05, H-24) are defined on the reference host (4 vCPU / 8 GiB, ARCHITECTURE §12) and would not be
   measured on a 16 GB runner; and the Phase 08 platform matrix (Windows + Docker Desktop, WSL2, VPS, Azure VM).
4. **Runner feasibility** is measured, not assumed. The documented standard runner for public repositories has 4 CPUs,
   16 GB RAM and 14 GB SSD, with passwordless `sudo`
   ([GitHub-hosted runners reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)). The
   `ubuntu-24.04` image runs kernel `7.0.0-1020-azure`, with Docker 28.0.4 and Compose 2.38.2
   ([Ubuntu2404-Readme](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md), image
   20261129.29.1). Neither source states whether Landlock is in the LSM list, or how much swap the runner has. Every heavy
   job therefore runs a probe first (kernel, LSMs, Landlock ABI in an unprivileged container, memory, swap, cgroup, disk)
   and records it in the step summary. `preflight.sh` then blocks below Landlock ABI 6 (ADR-029). If the runners do not
   offer ABI ≥ 6, the scanner refuses every analysis (fail closed), and `int`, `tools` and `sources` stay local. The
   sandbox is never weakened to fit a runner (H-32).
5. **Workflow hardening:** `permissions: contents: read` only; actions pinned by full commit SHA (`actions/checkout`
   v7.0.1, `actions/upload-artifact` v7.0.2); `persist-credentials: false`; no repository secrets; no
   `pull_request_target`; dispatch inputs and matrix values reach the shell through environment variables only. The only
   runner change is `vm.max_map_count`, which RUNBOOK asks of every host.
6. **Dispatch precondition.** GitHub runs `workflow_dispatch` only for a workflow file that exists on the default branch
   ([Manually running a workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)).
   Until the workflow reaches `main` by the owner's decision, the heavy groups can be dispatched only if GitHub accepts
   the branch's file with `--ref`. Otherwise they keep running locally, and the run reports say so.
7. **Ready** (CLAUDE.md "Development and CI workflow"): the fast CI and every heavy group green **on the same commit**.
   Local results from another build are never combined with CI results to declare a phase ready.

**Consequences.**

- New supply-chain surface: GitHub-hosted runner images and two GitHub-maintained actions (THREAT-MODEL T-42). The
  runner sees only public code and synthetic secrets, and holds no credential to the repository beyond the read-only
  token of its own run.
- Logs and artifacts of a public repository are visible to others. Platform logs are redacted by design (no tokens, no
  source code, no finding text). The secrets in them, if any, are the run's own synthetic values, which die with the VM.
- NFR-MNT-07 and Q-07 are revised. Phase 08 keeps the platform matrix and the evaluation of release automation.

## ADR-035 — Phase 05 reporting-engine details *(Approved — owner, 2026-12-09; revises ADR-011's field name)*

Choices made while implementing the result queries and the exports (FR-RES-03/04/07, FR-EXP-01…05, FR-COV-03) that
refine what the approved documents say; item 1 also revises the JSON field name of Approved ADR-011. No container,
network, privilege, database or stored file is added. Item 10 adds the libraries that ADR-020 and ARCHITECTURE §14
already name (Jinja2, WeasyPrint) and what they require. Items 1, 6, 10 and 11 are the owner's to confirm: item 1
revises an Approved ADR, item 10 adds dependencies that ADR-011 and ADR-020 do not name (and item 5 relies on util-linux
`choom` and `prlimit` from the base image), and items 6 and 11 bound what a PDF contains and how close a 10,000-finding
PDF comes to the backend's memory limit. The consequences list the PDF child's residual risks (THREAT-MODEL §6,
RR-10…RR-12) and the hardening options the owner decides on; none of those options is applied.

1. **Report contract v1.** `dsp_common.report.Report` with `schema_version: "1"`, published as
   `shared/schemas/report-v1.schema.json` (JSON Schema draft 2020-12, `$id` `urn:dsp:schema:report:v1`), served at
   `GET /api/report-schema/v1`; every export carries its version in the `X-DSP-Report-Schema: 1` header. The schema is
   generated from the model in serialization mode, so it describes written documents: every field an export always
   carries, defaults included, is required. A drift test fails when model and file differ. A breaking change needs
   `schema_version: "2"` and a new file; v1 is never edited in place once released. The field order puts the
   classification, notice, limitations, tool statuses and coverage before the findings (FR-COV-03).
   This item revises the field name of Approved ADR-011 ("JSON with `schemaVersion`"): the field is `schema_version`,
   and the version is also sent in the `X-DSP-Report-Schema` header. Reason: every property of the platform's
   contracts and of the existing results API is snake_case (`dsp_common`, `shared/schemas`), and a single camelCase
   property would be the only exception in the exported document. The rest of ADR-011 is unchanged. Subject to the
   owner's approval of this ADR ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.5).
2. **Query API.** `GET /api/analyses/{id}/summary` (everything except the findings), `.../findings` (filters on
   severity, kind, category, tool, suppression, multi-tool, CWE, path prefix and text; sort by severity, path, tool,
   kind or title; pages of at most 500), `.../tools/{tool}`. Sorting is deterministic (id first, then the key), so
   pages do not overlap. All of them answer `409` before the analysis is terminal and `410` while it is purged, like the
   existing results endpoint. The findings pages keep `https:` references only, like the exports (item 3, ST-XSS-04).
3. **What an export omits.** SonarQube links are dropped from every finding and from the report (the project and its
   UI are deleted with the analysis, so a link in a kept file would point to nothing or to a later analysis). Finding
   references keep `https:` URLs only. Titles, descriptions, limitations, tool reasons, notes and coverage reasons are
   scrubbed again with the same masking as the views. The source descriptor is a per-kind allowlist of fields (`kind`,
   `url`/`ref` or owner/repo/organization/project/alias/path); no credential, session or token field exists in the
   model.
4. **HTML.** One file, Jinja2 with autoescape and `StrictUndefined`, no script, no `style` attribute, no external URL.
   A CSP meta element `default-src 'none'; style-src 'sha256-…'` (the hash of the one embedded stylesheet) blocks
   everything else even if an escaping defect ever let markup through. Findings are `<details>` elements, so the file
   stays readable without JavaScript. English and pt-BR share one key set; a missing key fails the render. The HTML and
   the PDF print the tool versions, the source descriptor and the vulnerability DB (schema version, date, download
   time, digest, age, staleness; FR-RES-07).
5. **PDF in a child process.** WeasyPrint runs in a child process started per export, never in the API process: print
   HTML on stdin, PDF on stdout. The command is `choom -n 1000 -- prlimit --fsize=0 --core=0 --cpu=150 --nofile=256
   --as=4294967296 -- python -P -m app.reporting.pdf_child`. util-linux `choom` and `prlimit` (2.41.5, in the image's
   Debian base, VERSIONS.md; the scanner starts its tools through the same `prlimit`) set the OOM score and the
   rlimits on themselves and `exec` the next program, so both apply from `exec`, before Python starts in the child. No
   Python code runs between `fork` and `exec`: there is no `preexec_fn`, which is not safe in a process with threads,
   and the API runs work in threads. `-P` keeps the working directory `/` off the child's `sys.path`. The entry point
   (`app.reporting.pdf_child`) sets the same values again (`confine()`) before any third-party code loads, so the
   child is confined however it is started; only then does it import the renderer (`app.reporting.pdf_worker`, which
   has no entry point of its own), which reads the input, renders and writes the PDF.
   - Limits, soft equal to hard: `RLIMIT_FSIZE` 0 (no data can be written into a file; empty files can still be
     created), `RLIMIT_CORE` 0, 150 s of CPU, 256 open files, 4 GiB of address space; `oom_score_adj` 1000; a 120 s
     wall-clock timeout on the layout. Without `CAP_SYS_RESOURCE` (the backend drops every capability) the child
     cannot raise them.
   - Allowlisted environment (no secret, no proxy, `HOME=/nonexistent`), `cwd` `/`, stderr discarded, its own session
     and process group; every stop is a `SIGKILL` to the group.
   - The URL fetcher refuses every URL and raises WeasyPrint's `FatalURLFetchingError`, so a resource reference aborts
     the render instead of being skipped. Under `RLIMIT_FSIZE` 0 an `@font-face` rule fails even earlier: WeasyPrint
     cannot create the temporary directory it needs before it fetches.
   - Fail closed: a spawn the system refuses (pids limit, memory), a missing or failing wrapper, or a failing
     `confine()` fails the export (`500 EXPORT_FAILED`) and leaves no child (one exception, RR-12 under Consequences).

   Reasons: the single Uvicorn worker (ADR-002) also serves the egress gateway and the SSE streams and must not stall
   for tens of seconds; the layout memory is returned when the child exits; if the backend's memory limit is ever
   reached, the OOM killer prefers the child (the export fails) to the API with its sessions and results, though not
   absolutely (item 11, RR-11); and a discard can kill the child at once (item 7).
6. **Print layout and its bounds.** WeasyPrint's memory grows with the number of layout boxes. In the PDF each finding
   is one paragraph with a single text node (`white-space: pre-line`): severity and title, location, kind, tools and
   rules, CWE/CVE, package. The report itself orders the findings (severity, then path, then line), whatever order the
   analysis holds them in. The PDF lists the first **10,000 findings** at most, so the most severe ones (FR-EXP-03
   sizes the PDF for 10,000); above that a banner states how many of how many it lists and that the HTML and JSON list
   all of them.
   Rule descriptions are printed once in an appendix, at most 300 entries × 600 characters; a merged finding's
   description is listed under all of its rules together, because it comes from only one of them. The HTML and JSON
   always carry every finding and every description in full.
7. **Lifecycle.** Exports are built on request and streamed (`Cache-Control: no-store`, `Content-Disposition:
   attachment`); nothing is written to a file, and nginx does not buffer them to disk (`proxy_buffering off`). Each
   export holds a lease in the `AnalysisManager`. `purge()` (Discard or retention expiry; a cancelled or failed analysis
   keeps its results for the retention window, and a restart leaves none in memory) marks the analysis purging and
   cancels every lease before it drops the results: a running PDF child is killed and the transfer is aborted, never
   completed. The lease registers the child's kill as soon as the child exists, before any input is sent
   (`PdfJob.start(on_spawn=…)`), so a purge while the input is being sent kills the child at once; a kill registered
   on a lease that is already cancelled (a purge during the spawn itself) runs as soon as the spawn returns, and a
   child killed by then is sent no input. Either way the export answers `410`. Local measurements during a review, not
   validated bounds: with 10,000 findings and the child registered, the `SIGKILL` came 0.02–0.1 ms after the purge
   started and the `410` after 13–41 ms; a purge that lands during the spawn itself killed the child as soon as the
   spawn returned, before any input was sent, 3.3–6.3 ms after the purge started at 2,000 findings and 15–37 ms at
   10,000 (the rest of the spawn's pipe setup). With the registration made only once the start had returned (an
   earlier design), the child stayed unregistered for the whole start, 1.5–2.5 s. A start that is cancelled kills the
   child too. New exports get `410` during the purge and `404` after it. An export never extends the retention. A PDF
   sends no byte until its layout is done; meanwhile the route probes the connection every 0.5 s, and a client that
   leaves gets its child killed (`503 EXPORT_CANCELLED`) instead of holding the PDF slot until the render or the
   timeout ends. A stream the server stops after the first bytes (the client went away) kills the child before the
   response ends.
8. **Limits.** Rate limit `exports`, one bucket for every client and every format, drawn only by the export route: 20
   per minute, burst 10 (`429 RATE_LIMITED`, before any export starts). At most 4 exports at a time, of which 1 PDF;
   beyond that `429 EXPORT_BUSY`. The PDF slot is held from the start of the layout to the end of the transfer. PDF
   input is capped at 256 MiB of HTML (`500 EXPORT_TOO_LARGE`), and the child stops reading above it. The child's
   rlimits and timeout are those of item 5.
9. **Schema validation in tests without a new dependency.** The tests validate exports with a small validator
   (`backend/tests/schema_validator.py`) that implements exactly the keywords Pydantic emits and fails on any other
   keyword, instead of adding the `jsonschema` package.
10. **Dependencies.** Backend: `jinja2` 3.1.6 and `weasyprint` 70.0 with `markupsafe`, `pydyf`, `tinyhtml5`,
    `tinycss2`, `cssselect2`, `webencodings`, `pyphen`, `pillow`, `fonttools`, `brotli`, `zopfli`, hash-locked; Debian
    trixie `libpango-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz-subset0` and `fonts-dejavu-core` at exact versions
    (VERSIONS.md). Pyphen is tri-licensed GPL-2.0+/LGPL-2.1+/MPL-1.1 and is used unmodified.
11. **Measured cost (not a validated bound).** Measured on the current launch (item 5; the running-stack and CI runs
    also with the `on_spawn` registration of item 7), 2026-12-09, on the development workstation (Docker Desktop on
    WSL2, Docker VM 4.73 GiB); local measurements, not validated bounds. One CPU (`docker --cpus 1`, dev image, no
    `on_spawn`), 10,000 findings, four runs: render 34.6 s (the first run; its cause is not established), 19.9 s, 20.5 s
    and 23.1 s; child peak RSS 309 MiB, parent 114 MiB (a two-element-per-finding layout needed 857 MiB and 50.5 s).
    Running stack (`deploy/tests/report_check.py`, test overlay, six runs, every check passed except run 6's
    memory-peak check): PDF in 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s; the backend cgroup's `memory.peak`
    (cumulative since the container started, page cache included, with up to two 10,000-finding analyses retained)
    461 MiB, 481 MiB, 487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB, no OOM kill. Runs 3–6 ran after a host reboot,
    in the same restarted backend container, so each of their peaks covers the earlier ones; all six used the same
    images, whose backend code equals commit `ab06d52` except docstrings and comments in
    `backend/app/reporting/pdf.py`. Locally the margin is gone: run 6's stage-2 reading showed the cumulative peak at
    the limit, with 54 limit hits (`memory.events` `max`: usage about to go over the limit, which triggers reclaim) and
    no OOM kill ([cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)). That check's failure
    is classified environment (a cumulative counter on a long-lived container; CI and a fresh `make up` start a new
    one) and is not gate evidence, but it shows that repeated 10,000-finding renders in one container leave no margin
    ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.15). In CI (commit `ab06d52`, `int` group of
    heavy-tests runs 48315991609 and 48317876620, GitHub-hosted runner with 4 CPUs and 15 GiB, the backend at its own
    1 CPU and 512 MiB): PDF in 16.6 s in both runs, `memory.peak` 434 MiB and 435 MiB of 512 MiB (78 and 77 MiB of
    margin), no OOM kill; on commit `3ee9225` (documentation only, run 48367007105): 9.6 s, 435 MiB, no OOM kill
    ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §9). The reference host is Phase 08 (H-33). This
    local evidence strengthens the case for one of the options under Consequences (a higher `mem_limit`, a lower cap or
    a chunked render) before Phase 08; the choice is the owner's. The backend's limit is unchanged; if it is reached,
    item 5 makes the OOM killer prefer the child, so normally the PDF export fails and the API survives. That
    preference is not absolute (RR-11).
    Local measurements during a review (an ad-hoc harness, not in the repository), not validated bounds:
    - with about 0.8–1.5 MiB free before the spawn, the API was killed in 4 of 38 runs although the child was already
      at 1000; with 2 MiB free or more, in none of 74 runs. The kernel weighs each process by its resident pages and
      page tables plus the points its `oom_score_adj` adds (1000 adds about the whole limit in pages), so an API that
      alone holds about the whole limit can still outweigh a small child (badness computed from the kernel's task
      dump of one API kill: 132,638 pages for the API, 132,576 for the child);
    - event-loop stalls of 0.1–0.5 s injected during the spawn made no difference with this design: in the API kills
      the child was already at 1000. The earlier parent-`/proc`-write design was exposed to them by construction (the
      child kept the API's score until the event loop wrote it; see Rejected alternatives), not measured;
    - with the score set in `preexec_fn` (an earlier design), the API was killed in 18 of 18 runs at about 1 MiB free:
      the fork itself, a copy of the API at score 0, triggered the OOM kill;
    - with the backend container at `oom_score_adj` -500 (not applied, see Consequences), the child was killed in 16
      of 16 runs at about 1–1.7 MiB free.

    No test in the repository exercises an OOM kill (H-33).

**Consequences.**

- The backend image grows by the Pango/HarfBuzz libraries and one font (DejaVu). Reports render the same on every host.
- A PDF is less detailed than the HTML and JSON (item 6) and, above 10,000 findings, incomplete by design and labelled
  as such. Its rule appendix says that the HTML and JSON carry the full text.
- A 10,000-finding PDF comes close to the backend's 512 MiB (item 11); locally, repeated renders in one long-lived
  container reached it, with no OOM kill. Options for the owner if a larger margin is wanted: raise the backend's
  `mem_limit` (ARCHITECTURE §12, within the ≤ 6 GiB stack peak), lower the PDF cap, or a chunked render merged with
  `pypdf` (a new dependency).
- RR-11: the OOM preference of item 5 is not absolute (item 11): an API that alone holds about the whole 512 MiB can
  still be the victim, and the backend container then restarts without its sessions and retained results
  (`restart: unless-stopped`, compose.yaml; derived, not measured, H-35).
- RR-12, a residual risk without compromise: if asyncio fails to register a child it has already started
  (`pidfd_open` or the epoll registration failing; injected in a review, how likely it is was not measured), the
  export answers `500 EXPORT_FAILED` and that child is left waiting on stdin with no input until the container
  restarts. It never receives report data. Each occurrence holds about 58 MiB of the backend's 512 MiB (resident,
  measured) and one of its 128 pids until the restart; repeated occurrences accumulate, since the export frees its PDF
  slot, so a cause that persists (`ENOMEM` or `ENFILE`, not measured) shrinks the API's memory margin (RR-11) and its
  pids.
- RR-10, the residual risks of a compromised child. They need code execution inside the renderer, for example a
  memory-safety defect in Pango, HarfBuzz or fontTools reachable through text. The child runs as the API's uid (10001)
  in every namespace of the backend container. Measured during reviews with code injected at the child's Python start
  (ad-hoc harnesses, not in the repository; local measurements, not validated bounds), except where a point says it is
  derived (H-35: from compose.yaml, bootstrap.sh, the backend Dockerfile and the kernel documentation, not measured):
  1. OOM: it can lower its own `oom_score_adj` back to 0, the floor (the last value a `CAP_SYS_RESOURCE` process set;
     -1 is refused; [kernel `/proc` documentation, §3.1](https://docs.kernel.org/filesystems/proc.html)), and raise
     the API's to 1000, so that the API becomes the OOM victim.
  2. `prlimit(2)` on the API (same uid; [prlimit(2)](https://man7.org/linux/man-pages/man2/prlimit.2.html)): it can
     lower the API's hard limits irreversibly (`RLIMIT_NOFILE` measured). An `RLIMIT_CPU` limit makes the kernel
     `SIGKILL` the API (PID 1; container exit 137 measured), although a `SIGKILL` the child sends to PID 1 is dropped
     ([pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)). A `SIGTERM` reaches
     Uvicorn's handler: the API shuts down and the in-memory sessions and results are lost. After either, the backend
     container restarts (`restart: unless-stopped`; derived, not measured, H-35).
  3. It can read `/proc/<API pid>/environ`. Reading `/proc/<API pid>/mem` was refused only because the host's Yama
     `ptrace_scope` is 1 ([Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html)); at 0 it would be readable
     (derived, not measured, H-35). `/run/secrets/*` (the SonarQube admin password, the worker secret and the GitHub
     and Entra client secrets) are mode 0444 (the provider client secrets 0644; bootstrap.sh) in the shared mount
     namespace, so it can read them (derived, not measured on the stack, H-35).
  4. The shared `/tmp`: it can read and truncate the API's files and create empty files, directories, symlinks and
     FIFOs; writing data fails (`EFBIG`, `RLIMIT_FSIZE` 0).
  5. pids: it forked 124 processes before `EAGAIN`, after which the API could not start threads. A grandchild that
     calls `setsid()` escapes the process-group kill and outlives the export with the print HTML in its memory,
     reparented to the API (PID 1), and keeps the access of points 1–6 for later analyses until the container
     restarts (the escape is measured; the later access is derived, not measured, H-35).
  6. Networks: the same as the backend's (`edge`, `core`, `egress`); the API listener on the loopback is reachable.
     The deny-all fetcher stops the renderer's own fetches, not code running in the child. The `egress` network is a
     non-internal bridge (compose.yaml), so such code has direct outbound Internet access and can send out the print
     HTML and the readable secrets (point 3 above). The ADR-027 peer checks cannot tell it from the API (same network
     namespace): with the worker secret and the backend's address it can call the scanner's internal API as the
     backend, and with the SonarQube admin password it can administer SonarQube on `core` (derived from compose.yaml
     and bootstrap.sh, not measured; H-35).
- Decisions for the owner on RR-10…RR-12 (owner decision pending; none is applied; each changes a security control or
  the container configuration, and needs the owner's approval, by a new ADR where it changes an approved decision):
  1. accept the residual risks above as documented (THREAT-MODEL §6 RR-10…RR-12, T-43 and T-44; SECURITY §5.6), or
     choose among 2–5;
  2. `prctl(PR_SET_DUMPABLE, 0)` in the API at startup, the call the scanner worker already makes
     (`scanner/engine/process_security.py`): in a review it closed the API's score write, `environ` and `mem` to the
     child, not `prlimit`, `/tmp`, the loopback or the pids limit;
  3. an orphan sweep by the API (PID 1, so escaped descendants are reparented to it) after each PDF job, like the
     scanner's process-table sweep; it needs its own negative test;
  4. `oom_score_adj: -500` for the backend container: it closed the gap of item 11 in a review, but it changes the
     host-level OOM order against the other containers, and a compromised child could lower its own score to -500
     too;
  5. the PDF child under the ADR-029 Landlock launcher. Hypothesis H-34, not measured: it would restrict signals,
     ptrace, filesystem access and TCP for the child (and, by ADR-029's scopes, abstract UNIX sockets), but not
     `prlimit(2)` on the API or the cgroup pids limit.

  A separate uid for the child is not possible: it needs `CAP_SETUID` or a setuid helper, which the hardening forbids
  (`cap_drop: [ALL]`, `no-new-privileges`).
- Rejected alternatives: rendering in the API process (stalls the gateway, keeps the memory, makes the API the OOM
  victim); a PDF with every finding regardless of count (unbounded memory in a shared 512 MiB cgroup); setting the OOM
  score and the rlimits in `preexec_fn` (Python code between `fork` and `exec` in a process with threads, and the
  fork itself, a copy of the API at score 0, triggered an OOM kill that took the API in 18 of 18 runs at about 1 MiB
  free: item 11); the API writing the child's OOM score through `/proc` after the spawn (an intermediate design: the
  child kept the API's score until the event loop got to the write, so the API, the larger process, stayed the
  preferred OOM victim until then, and longer if the loop stalled; by construction, not measured. The round-5 review
  found that stalls no longer matter with `choom`, item 11).

**Decision (owner, 2026-12-09): approved as proposed,** items 1, 6, 10 and 11 included. The statements above that
leave a choice to the owner are answered as follows.
- Item 11 and the memory margin: no compose change. The margin stays hypothesis H-33, to be measured on the reference
  host in Phase 08.
- RR-10 is **not accepted as it is.** Options 2, 3 and 5 (`prctl(PR_SET_DUMPABLE, 0)` in the API, the orphan sweep
  after each PDF job, the PDF child under the ADR-029 Landlock launcher, the last one subject to H-34) are to be
  implemented in Phase 07, with their own ADR and tests. Until then none of them is applied and RR-10 stands as
  documented. What they do not cover is to be decided with the Phase 07 ADR; it is not accepted. Option 4
  (`oom_score_adj: -500`) is not applied.
- RR-11 is accepted on condition that H-33 holds on the reference host (Phase 08).
- RR-12 is accepted with the RUNBOOK §10.3 check.
- Item 7: retention is to fail closed at the expiry. From `retention_expires_at` the analysis and its exports answer
  as expired even before the retention pass purges them. This is to be implemented on the Phase 06 branch under a new
  ADR-036; it is not implemented yet.
- The VERSIONS.md gaps of item 10 (the Debian packages' transitive dependencies are not pinned; the licences of
  Pyphen's dictionaries are not legally reviewed) are confirmed as known gaps until the Phase 09 licence review.
