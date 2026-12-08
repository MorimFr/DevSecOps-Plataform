# Threat Model

> Status: **Phase 04 revision (2026-12-08)**. Method: STRIDE per data flow, Likelihood/Impact (L/M/H). Controls
> are designed unless §5 marks them *implemented* with their tests; even then, "implemented" means the
> listed tests pass, not that the threat is eliminated. §5 maps every threat to its controls and tests (test IDs in
> [TESTING-STRATEGY.md](TESTING-STRATEGY.md)).

## 1. System overview

```
[Browser]──127.0.0.1:3000──►[frontend]──►[backend]──egress──►GitHub / Entra / Azure DevOps APIs
   ▲ (SSH tunnel remotely)       │          │  └─ egress gateway (windows) ──► Git hosts / Trivy registries
                                 │          └──core──►[scanner: core only, tmpfs]
                                 └──►[sonarqube]◄──core──┘
                                         └──db──►[postgres]
                 [host dirs]──read-only──►[scanner]
```

## 2. Assets

| ID | Asset | Sensitivity |
|---|---|---|
| AS-1 | Provider tokens and PATs | Critical |
| AS-2 | Analysed source code | High |
| AS-3 | Findings (vulnerabilities, secrets) | High |
| AS-4 | Deployment secrets | High |
| AS-5 | Host integrity, LAN, cloud metadata | Critical |
| AS-6 | Allowlisted local directories | High |
| AS-7 | Integrity of results (no false "complete") | Medium |
| AS-8 | Availability | Low/Medium |

## 3. Actors

| Actor | Capability |
|---|---|
| Malicious repository author | Controls all repository/archive bytes (the most likely attacker). |
| Malicious website | Runs JS in the user's browser while the platform is open. |
| Network attacker | Reaches misconfigured exposed ports. |
| Compromised upstream | Tampered tool, image, rule pack or DB. |
| Unauthorized remote user | Reaches a remote host without SSH access controls. |
| Local user/process on the host | Reads volumes, logs, swap, `/proc`. |

## 4. Threats

| ID | Threat (STRIDE) | Scenario | L/I | Controls (SECURITY §) |
|---|---|---|---|---|
| T-01 | Zip Slip (T, E) | `../` entries, symlink entry followed by a write | H/H | §5.1 extractor, containment, no links, non-root, read-only rootfs |
| T-02 | Zip Bomb (D) | High ratio, many entries, nested | M/M | §5.1 limits (Q-05), tmpfs capacity, memory limits, timeout |
| T-03 | SSRF via Git URL (I, E) | Metadata IP, internal services, DNS rebinding, redirects, odd transports | M/H | §5.5 gateway with IP checks and pinning, HTTPS only, redirects off, scanner without a route (ADR-021) |
| T-04 | Command/argument injection (E) | Branch `--upload-pack=…`, paths starting with `-` | M/H | §5.4 argv, ref validation, `--` |
| T-05 | Path traversal in local dirs (I) | `../`, symlink escape | M/H | §5.3 |
| T-06 | Symlink exfiltration of container secrets (I) | Repository symlink → `/run/secrets/*`, `/proc/self/environ` | M/H | `core.symlinks=false`, extractor rejects links, local copy skips links. The scanner holds only the SHA-256 verifier of the worker secret, never the secret (ADR-027); the worker is non-dumpable. Sonar token only in the SonarScanner env. |
| T-07 | Repository-controlled tool config (T, I) | `sonar.host.url` → attacker (token + code exfiltration). Permissive `.gitleaks.toml`, `.checkov.yaml`, `.trivyignore` | H/H | ADR-018 (platform cwd, explicit config, CLI overrides). **Plus ADR-021: no egress during scans**. Project-scoped Sonar token. |
| T-08 | Code execution via tools (E) | Hooks, LFS filters, fsmonitor, Terraform module download, Helm/Kustomize remote fetch, builds | M/H | §5.2 hardened git, §5.4 no builds, Checkov without helm/kustomize, external modules off |
| T-09 | Parser exploit in a tool or git (E) | Crafted file → RCE in the scanner | L/H | Container isolation, **no internet route**, no long-lived tokens in the scanner, prompt patching. Residual RR-1. |
| T-10 | DNS rebinding / CSRF against the local service (S, I) | Malicious site drives `/api` | M/H | ADR-024: Host allowlist, Origin/Sec-Fetch checks, custom header, JSON or controlled multipart, no CORS |
| T-11 | Stored XSS via findings (T, E) | Script in file names, messages, snippets | H/M | React escaping, CSP, Jinja2 autoescape, scriptless HTML, deny-all PDF fetcher, `https:`-only links |
| T-12 | Token leakage (I) | Logs, URLs, argv, errors, reports, storage | M/H | §4, §7. Canary tests. |
| T-13 | Over-privileged provider access (E) | Write scopes misused | L/H | GitHub App `Contents/Metadata: read`. Entra `vso.profile`+`vso.code` only, no `user_impersonation`. Read-only client allowlist. |
| T-14 | SonarQube exposure (I, E) | Default admin, anonymous access beyond the boundary, rogue analysis | M/M | Admin rotated at bootstrap by the backend. **Fail-closed gate:** nginx serves SonarQube (on its own origin `sonar.localhost:<port>`, ADR-028) only while the backend has verified the bootstrap for the running instance (re-verified on restart, instance change and every 5 min) and no discarded project awaits deletion. Read-only proxy: GET/HEAD, login/admin paths not served, `Authorization`/`Cookie` stripped. No host port. No egress. Anonymous read only on public `dsp-*`. Anonymous cannot analyse (CB ≥ 26.10). |
| T-15 | Data remanence (I) | Recover deleted code from disk, WAL, ES segments, swap, logs | M/M | Scanner tmpfs + `memswap_limit`. SonarQube logical deletion + autovacuum + `make reset`. Log policy. FDE recommendation. Residual RR-3/RR-7/RR-8. |
| T-16 | Supply-chain compromise (T, E) | Tampered tool release (Trivy 2026) | M/H | Digests, checksums, signatures, blocked versions, reviewed updates, scanner isolation limits the blast radius |
| T-17 | Resource exhaustion (D) | Huge repository, pathological inputs | M/L | Limits, timeouts, tmpfs capacity, single-slot lock, finding cap |
| T-18 | Unauthorized remote access (S, I) | Port 3000 exposed on a VPS | M/H | Loopback binding, SSH tunnel only, `compose.remote.yaml` guard, NSG/firewall |
| T-19 | OAuth flow attacks (S) | Login CSRF, code injection, open redirect | L/M | ADR-024 callback controls, `state`+PKCE, fixed redirects, session rotation |
| T-20 | Misleading completeness (R, T) | A report suggests full verification while tools failed or coverage was missing | M/M | ADR-023 classification, coverage report, banners, "not a certification" statement |
| T-21 | Results tampering by a compromised scanner (T) | Exploited tool reports "no findings" | L/M | Isolation. Anomaly warnings (implausible durations). Residual. |
| T-22 | Egress gateway abuse (E, I) | Scanner (or another container) uses the gateway outside a window, or to an internal target | M/H | Not a generic proxy: `CONNECT`-only, scanner-only. Default deny. Explicit destination allowlists. Windows opened only by backend state. Source-IP and per-window token checks. IP class blocking. Invariant: no window during `SCANNING`/`FINALIZING`. |
| T-23 | Exfiltration during the acquisition window (I) | Exploited git sends data to the allowed (attacker) host | L/M | Window limited to one host for ≤ 10 min, only git runs, no other data in the workspace yet. Residual RR-1. |
| T-24 | Upload endpoint CSRF (T) | Cross-site multipart form posts a ZIP | M/M | ADR-024: custom header + Origin + Sec-Fetch-Site required on uploads, `upload_id` bound to the session |
| T-25 | Backend API reached from inside the stack (S, E) — *found in Phase 01* | A compromised scanner (or SonarQube) on `core` calls `backend:8000/api/*` directly, forging `Host`, `Origin`, `Sec-Fetch-Site` and `X-DSP-Request` headers, and acts as the operator | M/H | ADR-027 (Phase 02): `/api/*` and `/internal/sonar-gate` accept only the frontend's network identity (TCP peer address vs. Docker DNS), never headers. nginx listens only on its `public` address, so no container can relay through it. |
| T-27 | Same-origin SonarQube UI drives the platform (S, I, E) — *Phase 02 review* | A script in a SonarQube page (SonarQube XSS on untrusted analysis data, from Phase 03) runs on the platform's origin: same-origin `fetch` to `/api/*`, `localStorage`, non-`HttpOnly` cookies, scripting a SPA window | M/H | **Closed by ADR-028 option C (approved, implemented):** SonarQube runs on its own host `sonar.localhost:<port>`, so it has no access to the platform's cookies, storage or same-origin requests. The platform origin never serves SonarQube (302 to the SonarQube origin); the SonarQube origin never serves the platform (`/api/*` 404). The backend accepts only the platform's `Host`/`Origin`. SonarQube origin: CSP `connect-src 'self'`, `frame-ancestors 'none'`, COOP and CORP `same-origin`, no CORS, cookies and auth stripped. **Residual:** depends on the browser resolving `*.localhost` to the loopback (H-29) and enforcing the origin model (H-27), both tested in Edge and Firefox; option B is the fallback. |
| T-28 | SonarQube default credentials during startup (S, E) — *correction 1.1* | A direct `docker compose up`, a restart or an interrupted bootstrap exposes SonarQube with `admin:admin` through the published port | M/H | Fail-closed gate (`auth_request` → backend `/internal/sonar-gate`), closed while SonarQube is unavailable, not yet verified, failed verification or the status poll is stale; the default password is never usable through the proxy (`Authorization` stripped, login paths not served). |
| T-29 | Worker API abuse from inside the scanner (S, E) — *correction 1.2* | A tool process reads the worker secret (environment, `/proc`, files) and drives the worker API (purge, new jobs) | M/M | ADR-027: the scanner holds only the verifier; the worker API also requires the backend's address; worker non-dumpable; scrubbed tool environment. |
| T-30 | Same-UID tool interference in the scanner (T, I, E) — *Phase 02 final review, 3.3* | A compromised or malicious tool process (same UID as the worker) alters the snapshot before later tools read it, overwrites another tool's results, reads other jobs or uploads, signals or inspects the worker, connects to the worker API, or leaves processes behind | M/H | ADR-029: Landlock ruleset per tool (filesystem allow-list, TCP connect allow-list, signal and abstract-socket scopes), snapshot guard (permission bits, owner, modification/change times and `user.*` xattrs compared; mode, times and xattrs restored; tool failed and output discarded on any change; analysis stopped with `SNAPSHOT_INTEGRITY_LOST` when the snapshot cannot be restored), minimum Landlock ABI 6 or no analysis at all, output read with `O_NOFOLLOW` as a regular file, per-tool home/tmp, process-group kill + orphan sweep, worker non-dumpable. **Residual:** chmod/utimes/xattrs not covered by Landlock (guard), UDP (no route out), kernel ABI requirement (H-30: below ABI 6 the platform refuses analyses). |
| T-31 | Cleanup reported complete while artefacts remain (I) — *Phase 02 final review, 3.1/3.4* | A discard, expiry, cancel or failure purge cannot delete the SonarQube project/token (SonarQube down) or the scanner workspace (permission error, symlink), yet the platform reports the analysis gone, keeps serving the project, or reuses the workspace | M/M | In-memory cleanup registry with retries and backoff, confirmation by search; gate closed while any cleanup is pending; discard answers 202 `PENDING`/`FAILED` instead of 204; discarded analyses answer 410; reconciliation sweep (never touching live or retained analyses) at every (re)verification; workspace deletion confirmed with `lexists`, retried, symlinks unlinked not followed; a residual workspace blocks new jobs (503) and is reported in health. |
| T-32 | Egress tunnel outlives its window (I) — *Phase 02 final review, 3.2* | A tunnel is still closing (or a `CONNECT` still connecting) when the window closes; the gateway reports closed because no window object remains, and the scanners start while data can still leave | L/H | Gateway-level registry of live tunnels kept until both sockets and the task are confirmed closed; `close_window` fails closed (`EGRESS_CLOSE_UNCONFIRMED`) when it cannot confirm; the analysis is sealed before the close (new tunnels refused even while connecting); `SCANNING` requires `quiescent()`; a new window is refused while tunnels remain (`EGRESS_NOT_SETTLED`). |
| T-33 | SonarQube analysis token misuse (I, E) — *Phase 03* | The per-analysis token is read by a tool process, logged, left valid after the scan, or used to write into another project | L/M | Project analysis token scoped to `dsp-<id>` (ADR-007); backend → worker in the `POST /jobs/{id}/scan` body over `core` (ADR-027 peer + bearer), → SonarScanner only in its environment (`SONAR_TOKEN`), never argv/file/log; registered with the redaction logger; only the SonarQube tool receives it; Landlock allows that tool to connect to port 9000 only; revoked by the backend as soon as the scan ends (ADR-032), absence confirmed at purge. Tools run one at a time (orphans killed after each) and each runs in its own Landlock domain, which cannot ptrace — hence cannot read `/proc/<pid>/environ` of — a process outside it (ADR-029). **Residual:** SonarScanner itself and its plugins see the token while it is valid (by design; project-scoped, no egress). |
| T-34 | Vulnerability DB poisoning or fetch abuse (T, I) — *Phase 03* | A tampered or substituted Trivy DB hides advisories; the maintenance window is used to reach other hosts; a crafted archive writes outside the cache | L/M | Maintenance window only with no active analysis and no analysis while it is open (ADR-013/021); gateway allowlist = the three Trivy registry hosts; the fetcher (stdlib only, confined: read-write on its staging directory, connect to the gateway port only) refuses any other host itself, drops credentials on cross-host redirects, verifies the layer digest and size from the registry manifest over TLS, extracts only `trivy.db` and `metadata.json` as regular files with size caps (`O_EXCL`/`O_NOFOLLOW`); the worker re-validates (bolt magic, schema 2) and promotes by rename; scans read the DB read-only and offline; DB age shown, stale after 7 days. **Residual:** trust in the registry's content (same as Trivy's own download). |
| T-35 | Secrets or hostile text in tool output (I, T) — *Phase 03* | A tool message interpolates a matched secret or a credentialed URL; a crafted file name or message reaches the UI | M/M | Adapters never copy matched text, snippets or lines; secret findings carry a length-only hint; every tool text is masked (URL credentials, high-entropy tokens) and capped; references limited to `https:`; output files read as regular files with size caps; SonarQube texts go through the same masking. UI escaping and CSP (T-11). **Residual:** masking of free text is best effort; SonarQube's own UI shows source code unmasked (RR-2). |
| T-36 | Browser session theft, fixation or cross-session use (S, I) — *Phase 04* | A malicious site or another local browser profile reuses the session ID, plants one before the OAuth login, or uses another session's upload or provider token | L/H | ADR-033 item 2: 256-bit CSPRNG ID only in an `HttpOnly; SameSite=Lax` cookie (never in a URL, body or log), memory only, 8 h idle / 24 h absolute expiry, ID rotated after every OAuth callback, every write requires a session, uploads and pending flows bound to their session, ADR-024 guards unchanged. **Residual:** the cookie has no `Secure` flag (plain http on loopback, ADR-015); anyone with access to the browser profile holds the session (RR-5). |
| T-37 | Provider or Git credential leaks on its way to git (I) — *Phase 04* | The OAuth token, a PAT or the Git URL credential reaches the analysis record, a log, an error, argv, `/proc/*/cmdline`, the URL, the workspace or a tool | M/H | Backend: credential only in the in-memory session and in the job request body (backend → worker over `core`, ADR-027); the stored analysis request is stripped of it, the resolved source is dropped once the job exists; registered with the redacting logger. Scanner: credential only in the git process environment (`GIT_ASKPASS` helper reading two variables, or a bearer `extraHeader` in `GIT_CONFIG_*`), never argv, URL or file; other tools never see it; the git directory is wiped with the workspace. Error messages from git are classified, never shown. |
| T-38 | Valid provider token after disconnect (I) — *Phase 04* | The user disconnects; the provider still honours the token until it expires | L/M | Tokens forgotten from memory and from the redaction registry on disconnect, session deletion or expiry (ST-SEC-03). Revocation at the provider would need a write call (ADR-033 item 6). **Residual RR-9.** |
| T-39 | Host filesystem exposure through local sources (I) — *Phase 04* | A user path or alias reaches a host directory, a writable mount or a link out of the allowlisted tree | M/H | Nothing mounted by default; operator overlay of read-only binds under `/mnt/sources/<alias>` (ADR-033 item 10); a writable alias is refused; alias + relative path only, no host path in the API; containment checks; links skipped and reported; copy into the tmpfs workspace with entry, size and depth limits (SECURITY §5.3). |
| T-40 | Hostile provider responses (T, I) — *Phase 04* | A compromised or spoofed API (or an attacker-named repository) returns names with path separators, option prefixes or control characters, huge bodies or redirects | L/M | Pinned HTTPS hosts with certificate verification, no redirects, bounded bodies (ADR-033 item 5); every owner, repository, organization, project and branch validated against strict patterns and dropped when invalid; clone URLs rebuilt by the backend and percent-encoded, then checked again by the scanner. |
| T-41 | Repository attributes hide history from Gitleaks (T) — *Phase 04* | `.gitattributes` marks files `binary` or `-diff`, so `git log -p` omits a committed secret | M/M | `GIT_ATTR_SOURCE` = empty tree, empty work tree and index for the history scan (ADR-033 item 8). |
| T-42 | Project CI supply chain (T, I) — *ADR-034* | A compromised or mutable third-party action, an untrusted pull request or a CI log exposes or alters the project: a tag moved to new code, a write token used by injected code, a secret printed to a public log | L/M | Actions pinned by full commit SHA; `permissions: contents: read`; `persist-credentials: false`; no repository secrets and no `pull_request_target`; inputs reach the shell through environment variables only; each heavy group on a fresh, disposable runner with synthetic secrets; redacted platform logs; 7-day artifact retention. CI validates the repository only and never analyses user code (REQUIREMENTS §5). |
| T-26 | Frontend outbound connectivity (I) — *found in Phase 01* | The publish network `public` gives nginx a route out on Docker Desktop (ADR-025) | L/L | nginx makes no outbound connections (fixed upstreams, Docker DNS only, no user URLs), non-root, read-only, no secrets. Linux: masquerade disabled (H-26). |

## 5. Threat → control → test traceability

| Threat | Primary controls | Tests (TESTING-STRATEGY) |
|---|---|---|
| T-01, T-02 | Safe extractor, limits | ST-ZIP-01…06 |
| T-03, T-22 | Egress gateway, allowlists, IP checks, tunnels terminated before scanning (RR-1) | ST-NET-01…10 |
| T-04 | argv builders, ref validation | ST-INJ-01…03 |
| T-05 | Local-dir containment | ST-PATH-01…03 |
| T-06 | No symlinks, secret isolation | ST-LINK-01…03 |
| T-07 | ADR-018 + isolation | ST-CFG-01…05, ST-NET-03 |
| T-08 | Hardened git, no builds | ST-EXEC-01…05 |
| T-09, T-21 | Isolation | ST-HARD-01, ST-NET-02 |
| T-10, T-19, T-24 | ADR-024 | ST-WEB-01…08 |
| T-11 | Escaping, CSP | ST-XSS-01…04 |
| T-12 | Redaction, memory-only tokens | ST-SEC-01…04 |
| T-13 | Least privilege | ST-PRV-01…03 |
| T-14 | SonarQube permissions | ST-SQ-01…05 |
| T-15 | tmpfs, swap, logs | ST-DATA-01…06 |
| T-16 | Pinning | ST-SUP-01…02 |
| T-17 | Limits | ST-DOS-01…03 |
| T-18 | Loopback, remote guard | ST-HARD-02, ST-REM-01…02 |
| T-20 | Classification, coverage | FT-CLS-01…03, FT-COV-01…03 |
| T-23 | Window scope and timeout | ST-NET-05, ST-NET-06 |
| T-25 | Network identity, nginx `public`-only listener (ADR-027) — *implemented (Phase 02)* | ST-NET-11 (`make net-check`), `test_peers.py`, `test_netid.py` |
| T-27 | Separate SonarQube origin (ADR-028 option C) — *implemented* | ST-WEB-09 (`make net-check`, `test_config.py`, `test_guards.py`, `test_api.py`), ST-WEB-10 (`make test-browser`, H-27/H-29), ST-SQ-06 on the SonarQube origin (`make test-gate`) |
| T-28 | Fail-closed SonarQube gate — *implemented (Phase 02)* | `deploy/tests/gate_check.sh` (S1–S6), `test_gate.py` |
| T-29 | Verifier-only scanner, peer + bearer on the worker API — *implemented (Phase 02)* | `make net-check` (worker section), `secret-probe` scenario (`engine_check.py`), scanner `test_api.py` |
| T-22, T-23 (Phase 02 status) | Gateway implemented: CONNECT-only, scanner-only, windows, token, IP classes, pinning, caps, tunnels terminated on close | `test_gateway.py`, `test_policy.py`, ST-NET-02/06…10 in `engine_check.py` and `make net-check` |
| T-30 | Landlock per tool (ADR-029), snapshot guard, safe output reading, orphan sweep — *implemented* | ST-ISO-01…04 (`test_isolation.py`, `engine_check.py` isolation section) |
| T-31 | Cleanup registry, confirmation, reconciliation, workspace wipe confirmation — *implemented* | ST-DATA-07, ST-DATA-08 (`test_gate.py`, `test_manager.py`, `test_api.py`, `test_workspace.py`, `test_jobs.py`, `engine_check.py` SonarQube section) |
| T-32 | Live-tunnel registry, confirmed close, sealed analysis — *implemented* | ST-NET-13 (`test_gateway.py`, `test_manager.py`), ST-NET-10 (`engine_check.py`) |
| T-07 (Phase 03 status) | Platform configuration only, CLI overrides, repository config files counted and listed as ignored, inline suppressions reported — *implemented* | ST-CFG-01…05: `scanner/tests/test_real_adapters.py` (command invariants), `deploy/tests/tools_check.py` (malicious-configuration repository) |
| T-08 (Phase 03 status) | No build, install or fetch by any tool: Checkov `--skip-download` and no external modules, no `helm`/`kustomize` binaries (UNAVAILABLE), Trivy offline with `--skip-db-update`/`--skip-java-db-update`, no package manager in the scanner path, `cwd` outside the snapshot — *implemented for the scanners; git hooks, LFS and submodules (ST-EXEC-01…03) are Phase 04 (implemented, see the Phase 04 rows below)* | ST-EXEC-04/05: `tools_check.py` malicious repository (remote Terraform modules, Helm dependencies, remote Kustomize base, install scripts, Maven exec plugin, `setup.py`, `Makefile`: coverage REDUCED/UNAVAILABLE, no CONNECT reached the gateway, snapshot unchanged, sentinel absent) |
| T-09, T-21 (Phase 03 status) | No egress during scans with the real tools | `tools_check.py`: scanner on internal networks only, direct outbound connection refused, and for every analysis the gateway's own log shows no window opened and no tunnel allowed |
| T-33 | Token lifecycle, env-only, revoked after the scan — *implemented* | `backend/tests/test_sonar_flow.py`, `scanner/tests/test_real_adapters.py`, `tools_check.py` (token absent after the scan and after the discard) |
| T-34 | Maintenance window, confined fetcher, digest/size, two-file extraction, validation — *implemented* | `scanner/tests/test_vulndb.py`, `backend/tests/test_sonar_flow.py` (window and refusals), `tools_check.py` (update through the gateway) |
| T-35 | Masking, no snippets, length-only secret hints — *implemented* | ST-SEC-02: `test_real_adapters.py`, `backend/tests/test_findings.py`, `tools_check.py` (random canaries absent from results, status, timeline and logs) |
| T-01, T-02 (Phase 04 status) | Safe extractor in the scanner, limits at their values, intake removed — *implemented* | ST-ZIP-01…06: `scanner/tests/test_sources_extract.py`, `test_sources_jobs.py`, `backend/tests/test_multipart.py` (ST-ZIP-04 upload size), `sources_check.py` (traversal, ratio, corrupt, intake removal on the running stack) |
| T-03, T-04, T-08 (Phase 04 status) | Git URL validation and host allowlist in the backend and again in the scanner, clone through the gateway window, hardened git (no hooks, filters, LFS, submodules, symlinks), argv builders — *implemented* | ST-INJ-01/02 and ST-EXEC-01…03, ST-LINK-01: `scanner/tests/test_sources_git.py`; ST-INJ-01: `backend/tests/test_providers.py`; P-01 and the window closed before `SCANNING`: `sources_check.py` |
| T-05, T-06 (Phase 04 status) | Local copy containment, links skipped, read-only alias required — *implemented* | ST-PATH-01…03, ST-LINK-02: `scanner/tests/test_sources_localcopy.py`, `test_sources_jobs.py`, `sources_check.py` |
| T-13 (Phase 04 status) | Read-only client allowlist, scopes — *implemented*; real registrations — *manual* | ST-PRV-01/02: `backend/tests/test_providers.py`; ST-PRV-03: manual checklist (RUNBOOK §9), not run |
| T-19, T-36 | Sessions, single-use `state` bound to the session, PKCE S256, fixed redirect, rotation, canonical origin — *implemented* | ST-WEB-06/07: `backend/tests/test_provider_routes.py`, `test_sessions.py`, `sources_check.py` (forged callback) |
| T-12, T-37 | Credential path backend → worker → git environment, stripped request, redaction — *implemented* | ST-SEC-01: `test_provider_routes.py`, `scanner/tests/test_sources_git.py`, `test_sources_jobs.py`, `sources_check.py` (canary credential absent from API, logs, `/proc` and tmpfs) |
| T-38 | Forget on disconnect, expiry and deletion — *implemented* | ST-SEC-03: `test_sessions.py`, `test_provider_routes.py`, `test_providers.py` |
| T-39 | Operator overlay, read-only binds, alias + relative path — *implemented* | ST-PATH-01…03 (above), `sources_check.py` (read-only probe, unknown alias, traversal) |
| T-40 | Strict validation of provider data — *implemented* | ST-INJ-03: `test_providers.py`, `test_provider_routes.py` |
| T-41 | Attribute neutralization for the history scan — *implemented* | `scanner/tests/test_sources_git.py::test_history_scan_ignores_repository_attributes` |
| T-42 | CI hardening of `.github/workflows/*.yml` — *implemented* | Workflow review (SHA pins, permissions, triggers); the `secret-scan` job of `ci.yml` on every pull request (green on PR #1); `.gitleaks.toml` limited to exact synthetic values |
| T-26 | ADR-025, nginx configuration | `make net-check` (frontend egress reported), H-26 |

## 6. Residual risks — individual assessment (owner decision required per risk, P-04)

Probability (P) and impact (I): L/M/H. **Owner decisions recorded 2026-12-07** (Phase 00 final approval). Each
condition below is binding: a deployment that does not meet it is outside the accepted risk.

### RR-1 — Exfiltration during an acquisition egress window
- **Description:** while the window is open (≤ 10 min, one allowlisted Git host), a git process compromised by a
  malicious repository could send data to that host. A compromised scanner can also always reach SonarQube on `core`.
- **P: Low.** It needs a working exploit in the pinned, patched git, delivered by the very repository being cloned.
- **I: Medium.**
  - At that moment the scanner holds only the repository being cloned and the short-lived, **read-only** clone
    credential.
  - No other analysis exists (single slot).
  - SonarQube contains at most the current project.
- **Mitigation:**
  - Window limited to one allowlisted host and closed before any tool runs.
  - `CONNECT`-only gateway with IP pinning.
  - Hardened git (no hooks, LFS or submodules), prompt git patching.
  - Read-only, short-lived tokens. Project-scoped Sonar token.
- **Justification for acceptance:** removing it would need a separate fetch container or TLS inspection. Both are
  excluded by the five-container constraint and the simplicity goal.
- **Recommendation:** accept.
- **Owner decision:** **accepted with condition.** Before any scanner tool starts, the gateway must **terminate every
  existing tunnel** of the window, not only refuse new `CONNECT`s. The `SCANNING` transition is blocked until the
  gateway reports zero open connections (ADR-021, test ST-NET-10).

### RR-2 — Unmasked source code and secrets in the SonarQube UI
- **Description:** SonarQube's source viewer shows analysed files as they are, including any secret, for the lifetime
  of the project (≤ 60 min).
- **P: High.** Any repository containing secrets.
- **I: Medium.**
  - Visible only inside the trust boundary (loopback/SSH tunnel), to the same operator who could read the source
    anyway.
  - The exposure ends at purge.
- **Mitigation:** anonymous read-only access only within the boundary, warning next to the SonarQube link, 60-minute
  retention, Discard, logical deletion.
- **Justification:** this is inherent to Q-01 (native UI access). The only full mitigation is removing the native UI
  link.
- **Recommendation:** accept.
- **Owner decision:** **accepted.**

### RR-3 — Residual persistence of SonarQube data on disk
- **Description:** SonarQube/PostgreSQL use named volumes (P-02). Deleted projects, including **full source files**,
  can remain physically on disk in PostgreSQL dead tuples, free pages and WAL, Elasticsearch segments, and
  filesystem/SSD blocks. On Docker Desktop this is inside the WSL2 VHDX on the Windows drive.
- **P: High.** Data is written to disk on every analysis that includes SonarQube.
- **I: Medium.** Recovery needs host-level disk access (admin/forensics, stolen device, disk image or backup). With
  that access, the code of past analyses may be recoverable.
- **Mitigation:**
  - Logical deletion at purge and by the sweep. Autovacuum.
  - `make reset` (drops the volumes).
  - Volumes never exposed.
  - **Full-disk encryption recommended** on every host, which neutralizes the lost or stolen device scenario.
  - Hosts must be excluded from unencrypted backups.
- **Justification:** the owner chose configuration persistence and simplicity over ephemeral SonarQube storage (P-02).
  The SonarQube analysis can also be deselected per analysis for highly sensitive code.
- **Recommendation:** accept, **on condition** that hosts processing sensitive code use full-disk encryption.
- **Owner decision:** **accepted with condition:** full-disk encryption on every host that processes sensitive code.

### RR-4 — Memory not scrubbed (Python)
- **Description:** Python cannot securely wipe memory. Tokens and results are dereferenced on logout or purge, but the
  bytes stay until overwritten.
- **P: Low.** Needs memory access to the backend process (root on the host, or a core dump).
- **I: High.** Live provider tokens, though read-only and short-lived.
- **Mitigation:**
  - The backend has no swap access (`memswap_limit`).
  - Core dumps disabled (`RLIMIT_CORE=0`).
  - Non-root container without capabilities.
  - Tokens expire (GitHub 8 h) and are read-only.
- **Justification:** this is a language/runtime limitation. Alternatives (native secret store, another language) are
  disproportionate for the MVP.
- **Recommendation:** accept.
- **Owner decision:** **accepted.**

### RR-5 — Single-user trust model
- **Description:** there is no platform login. Anyone who reaches the UI (local user of the machine, or anyone with SSH
  access to the remote host) can use the connected provider sessions, the allowlisted local directories, the results
  and the SonarQube UI.
- **P: Medium.** Shared workstations or shared SSH accounts make it realistic.
- **I: High.** Read access to private repositories through the connected sessions.
- **Mitigation:**
  - Loopback binding, Host/Origin/CSRF guards.
  - SSH key-only, per-person access remotely.
  - Session idle timeout and manual disconnect.
  - Read-only scopes.
  - Operator-controlled directory allowlist.
- **Justification:** "no administrative login" is an approved requirement. One operator per deployment is an explicit
  assumption (A-01).
- **Recommendation:** accept, **on condition** of one operator per deployment and personal SSH keys.
- **Owner decision:** **accepted with condition:** one operator per installation, and individual SSH keys for remote
  deployments.

### RR-6 — Coverage gaps by design
- **Description:**
  - No builds, so Java/C#/VB.NET have no SonarQube analysis and Kotlin is reduced.
  - Helm, Kustomize and CDK are not analysed.
  - SCA needs lockfiles. Semgrep CE is intra-file only.
- **P: High** (certain). **I: Medium.** Vulnerabilities in uncovered content can be missed.
- **Mitigation:** COVERAGE-MATRIX, the `LIMITED`/`PARTIAL` classification, coverage report and limitations in every
  view and export, and the "not a certification" statement.
- **Justification:** the owner accepted the coverage limitations in P-05.
- **Recommendation:** accept (covered by P-05; confirm).
- **Owner decision:** **accepted.**

### RR-7 — Host-level memory persistence outside container control
- **Description:** data in RAM may reach disk through mechanisms the containers do not control:
  - host or WSL2 VM swap used by other processes (WSL default swap = 25 % of RAM);
  - Windows hibernation file;
  - kernel or host crash dumps.
- **P: Low. I: Medium.**
- **Mitigation:** `memswap_limit == mem_limit` on the scanner and backend (H-03). Guidance: `swap=0` in `.wslconfig`,
  disable hibernation, FDE.
- **Justification:** outside the application's control. Covered by host-hardening guidance.
- **Recommendation:** accept.
- **Owner decision:** **accepted with condition:** the host swap, hibernation and crash-dump protections (RUNBOOK) are
  applied **before** the platform is used with sensitive data.

### RR-8 — Metadata in Docker log files on disk
- **Description:** container stdout is stored by the Docker logging driver on host/VM disk. Platform logs exclude code,
  secrets and finding text, but SonarQube logs may include project keys and file paths.
- **P: Medium. I: Low.**
- **Mitigation:** log policy and redaction (SECURITY §7), `local` driver with rotation, SonarQube file logs on tmpfs.
  Optional `logging.driver: none` profile for `scanner` and `sonarqube`.
- **Justification:** operability needs logs. The content is limited to metadata.
- **Recommendation:** accept.
- **Owner decision:** **accepted.**

### RR-9 — Provider tokens remain valid at the provider after disconnect *(Phase 04, accepted by the owner 2026-12-08)*
- **Description:** disconnecting a provider, deleting the session or its expiry removes the token from the platform's
  memory, but the provider keeps honouring it until it expires: a GitHub user access token for up to 8 h, an Entra
  access token for about 1 h, refresh tokens longer. Someone who copied the token before the disconnect (only possible
  through a compromise of the backend process or of the user's machine) could keep using it read-only.
- **P: Low.** No copy exists in the platform: memory only, never logged, never in a URL, a file or the browser.
- **I: Medium.** The tokens are read-only (`Contents`/`Metadata: read`; `vso.profile` + `vso.code`).
- **Mitigation:** least privilege, memory-only storage, redaction, short access-token lifetimes. The user can revoke
  the authorization in the provider's settings (RUNBOOK §9). Revocation by the platform would need a write call to
  the provider, excluded by the read-only allowlist (ADR-033 item 6).
- **Recommendation:** accept. Revisit if a provider offers a per-token revocation that the read-only design can use.
- **Owner decision:** **accepted** (2026-12-08). Disconnecting removes the token from the platform's memory but does
  not revoke the authorization at GitHub or Microsoft. The UI (Phase 06) must say so explicitly at the disconnect
  action and explain how to revoke the authorization at the provider (RUNBOOK §9.8). No remote revocation and no
  additional provider permission are added.

### Summary

| ID | Risk | P | I | Recommendation | Owner decision |
|---|---|---|---|---|---|
| RR-1 | Exfiltration during acquisition window | L | M | Accept | **Accepted with condition:** all existing gateway connections terminated before scanners start (not only new `CONNECT`s blocked) |
| RR-2 | Unmasked code/secrets in the SonarQube UI | H | M | Accept | **Accepted** |
| RR-3 | SonarQube data remanence on disk | H | M | Accept with FDE condition | **Accepted with condition:** full-disk encryption on hosts processing sensitive code |
| RR-4 | Memory not scrubbed | L | H | Accept | **Accepted** |
| RR-5 | Single-user trust model | M | H | Accept with one-operator condition | **Accepted with condition:** one operator per installation, individual SSH keys remotely |
| RR-6 | Coverage gaps by design | H | M | Accept (P-05) | **Accepted** |
| RR-7 | Host swap/hibernation/crash dumps | L | M | Accept | **Accepted with condition:** host swap, hibernation and crash-dump protections applied before use with sensitive data |
| RR-8 | Log metadata on disk | M | L | Accept | **Accepted** |
| RR-9 | Provider token valid at the provider after disconnect | L | M | Accept | **Accepted with condition:** the UI states that disconnecting does not revoke the authorization and explains how to revoke it at the provider |

## 7. Review log

| Date | Phase | Change |
|---|---|---|
| 2026-12-07 | 00 | Initial model. |
| 2026-12-07 | 00 (final review) | Added T-20…T-24 (completeness, gateway, acquisition window, upload CSRF). Scanner isolation via ADR-021. tmpfs storage. Traceability table. |
| 2026-12-07 | 00 (owner decisions) | P-01 gateway conditions (not a generic proxy, allowlists). P-02 SonarQube/PostgreSQL on volumes (RR-3 now certain). Individual residual-risk assessments, pending owner decisions. |
| 2026-12-07 | 00 (final approval) | Owner decisions on RR-1…RR-8 recorded. RR-1 condition adds the "terminate existing tunnels" invariant (ST-NET-10). |
| 2026-12-07 | 01 | T-25 (scanner/SonarQube can reach the backend API over `core`) and T-26 (frontend publish network has egress on Docker Desktop) found during the Phase 01 network checks. |
| 2026-12-07 | 02 | T-25 closed by ADR-027 (tests ST-NET-11). New T-27 (same-origin SonarQube, ADR-028 proposed), T-28 (startup default credentials, fail-closed gate), T-29 (worker secret inside the scanner). New data flows: browser → nginx → backend upload stream → scanner `/uploads/{id}` (tmpfs); nginx `auth_request` → backend `/internal/sonar-gate`; scanner → backend `:3128` CONNECT (windows only); backend → SonarQube admin API (bootstrap, verification, `dsp-*` cleanup). |
| 2026-12-07 | 02 (final review) | ADR-027 approved. T-27 closed by ADR-028 option C (SonarQube on `sonar.localhost`; new data flow: browser → nginx SonarQube virtual host → SonarQube, the platform virtual host no longer proxies SonarQube). New T-30 (same-UID tool interference, ADR-029 Landlock), T-31 (cleanup reported complete while artefacts remain), T-32 (tunnel outliving its window). New data flows: backend → SonarQube admin API for confirmed cleanup and reconciliation sweeps; worker → tool via the Landlock launcher. |
| 2026-12-08 | 03 | New data flows: backend → worker scan request carrying the SonarQube analysis token → SonarScanner environment → SonarQube `:9000` over `core`; backend → SonarQube Web API (Compute Engine task, issues, hotspots, measures, quality gate, token revocation); worker → confined fetcher → gateway maintenance window → Trivy registries → `tool_cache` volume (persistent, DB only); tools → read-only DB. New T-33 (token), T-34 (DB poisoning / window abuse), T-35 (secrets and hostile text in tool output). T-07 controls implemented for the five tools. |
| 2026-12-08 | 04 | New data flows: browser → backend session cookie (`dsp_session`); browser → provider authorization page → backend callback (`code`, `state`) → provider token endpoint (allowlisted client, MSAL for Entra) → in-memory session; backend → GitHub / Azure DevOps read-only APIs (listings); backend → worker job request carrying the clone credential → git environment → gateway acquisition window → Git host; operator overlay → read-only `/mnt/sources/<alias>` → local copy into the workspace; scanner → backend list of local aliases. New T-36 (sessions), T-37 (credential path), T-38 (token valid after disconnect, RR-9), T-39 (local sources), T-40 (hostile provider data), T-41 (attributes hiding history). T-01…T-06, T-08, T-13 and T-19 controls implemented (ST-PRV-03 manual, not run). RR-9 added, owner decision pending. |
| 2026-12-08 | 04 (CI) | ADR-034 approved by the owner (Q-07 / NFR-MNT-07 revised). New data flow: repository → GitHub-hosted runner (public code, synthetic secrets generated per run) → public logs and 7-day artifacts. New T-42 (CI supply chain). No platform data flow changes. |
| 2026-12-08 | 04 (gate) | RR-9 accepted by the owner, with the UI notice as its condition. ADR-030 (option C), ADR-031, ADR-032 and ADR-033 approved. |
