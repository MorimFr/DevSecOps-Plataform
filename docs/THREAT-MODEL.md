# Threat Model

> Status: **Phase 02 revision (2026-12-07)**. Method: STRIDE per data flow, Likelihood/Impact (L/M/H). Controls
> are designed unless §5 marks them *implemented (Phase 02)* with their tests; even then, "implemented" means the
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
| T-30 | Same-UID tool interference in the scanner (T, I, E) — *Phase 02 final review, 3.3* | A compromised or malicious tool process (same UID as the worker) alters the snapshot before later tools read it, overwrites another tool's results, reads other jobs or uploads, signals or inspects the worker, connects to the worker API, or leaves processes behind | M/H | ADR-029: Landlock ruleset per tool (filesystem allow-list, TCP connect allow-list, signal and abstract-socket scopes), snapshot guard (permission bits restored, tool failed and output discarded on any change), output read with `O_NOFOLLOW` as a regular file, per-tool home/tmp, process-group kill + orphan sweep, worker non-dumpable. **Residual:** chmod/utimes/xattrs not covered by Landlock (guard), UDP (no route out), kernel ABI requirement (H-30). |
| T-31 | Cleanup reported complete while artefacts remain (I) — *Phase 02 final review, 3.1/3.4* | A discard, expiry, cancel or failure purge cannot delete the SonarQube project/token (SonarQube down) or the scanner workspace (permission error, symlink), yet the platform reports the analysis gone, keeps serving the project, or reuses the workspace | M/M | In-memory cleanup registry with retries and backoff, confirmation by search; gate closed while any cleanup is pending; discard answers 202 `PENDING`/`FAILED` instead of 204; discarded analyses answer 410; reconciliation sweep (never touching live or retained analyses) at every (re)verification; workspace deletion confirmed with `lexists`, retried, symlinks unlinked not followed; a residual workspace blocks new jobs (503) and is reported in health. |
| T-32 | Egress tunnel outlives its window (I) — *Phase 02 final review, 3.2* | A tunnel is still closing (or a `CONNECT` still connecting) when the window closes; the gateway reports closed because no window object remains, and the scanners start while data can still leave | L/H | Gateway-level registry of live tunnels kept until both sockets and the task are confirmed closed; `close_window` fails closed (`EGRESS_CLOSE_UNCONFIRMED`) when it cannot confirm; the analysis is sealed before the close (new tunnels refused even while connecting); `SCANNING` requires `quiescent()`; a new window is refused while tunnels remain (`EGRESS_NOT_SETTLED`). |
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
