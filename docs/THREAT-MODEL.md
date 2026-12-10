# Threat Model

> Status: **Phase 06 revision (2026-12-10)**. Method: STRIDE per data flow, Likelihood/Impact (L/M/H). Controls
> are designed unless §5 marks them *implemented* with their tests; even then, "implemented" means the
> listed tests pass, not that the threat is eliminated. §5 maps every threat to its controls and tests (test IDs in
> [TESTING-STRATEGY.md](TESTING-STRATEGY.md)).

## 1. System overview

```
[Browser]──127.0.0.1:3000──►[frontend]──►[backend]──egress──►GitHub / Entra / Azure DevOps APIs
   ▲ (SSH tunnel remotely)       │          │  ├─ egress gateway (windows) ──► Git hosts / Trivy registries
                                 │          │  └─ PDF child (pipes only: HTML in, PDF out; no fetch, no file data)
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
| T-11 | Stored XSS via findings (T, E) | Script in file names, messages, snippets | H/M | React escaping, CSP, Jinja2 autoescape, scriptless HTML with a CSP meta element (`default-src 'none'`), deny-all PDF fetcher that aborts the render, `https:`-only links printed as text (ADR-035 items 4, 5) |
| T-12 | Token leakage (I) | Logs, URLs, argv, errors, reports, storage | M/H | §4, §7. Canary tests. Exports: built from the masked model and scrubbed again, no credential field, no SonarQube link (§8, ADR-035 item 3). |
| T-13 | Over-privileged provider access (E) | Write scopes misused | L/H | GitHub App `Contents/Metadata: read`. Entra `vso.profile`+`vso.code` only, no `user_impersonation`. Read-only client allowlist. |
| T-14 | SonarQube exposure (I, E) | Default admin, anonymous access beyond the boundary, rogue analysis | M/M | Admin rotated at bootstrap by the backend. **Fail-closed gate:** nginx serves SonarQube (on its own origin `sonar.localhost:<port>`, ADR-028) only while the backend has verified the bootstrap for the running instance (re-verified on restart, instance change and every 5 min) and no discarded project awaits deletion. Read-only proxy: GET/HEAD, login/admin paths not served, `Authorization`/`Cookie` stripped. No host port. No egress. Anonymous read only on public `dsp-*`. Anonymous cannot analyse (CB ≥ 26.10). |
| T-15 | Data remanence (I) | Recover deleted code from disk, WAL, ES segments, swap, logs | M/M | Scanner tmpfs + `memswap_limit`. SonarQube logical deletion + autovacuum + `make reset`. Log policy. FDE recommendation. Residual RR-3/RR-7/RR-8. |
| T-16 | Supply-chain compromise (T, E) | Tampered tool release (Trivy 2026) | M/H | Digests, checksums, signatures, blocked versions, reviewed updates, scanner isolation limits the blast radius |
| T-17 | Resource exhaustion (D) | Huge repository, pathological inputs | M/L | Limits, timeouts, tmpfs capacity, single-slot lock, finding cap |
| T-18 | Unauthorized remote access (S, I) | Port 3000 exposed on a VPS | M/H | Loopback binding, SSH tunnel only, `compose.remote.yaml` guard, NSG/firewall |
| T-19 | OAuth flow attacks (S) | Login CSRF, code injection, open redirect | L/M | ADR-024 callback controls, `state`+PKCE, fixed redirects, session rotation |
| T-20 | Misleading completeness (R, T) | A report suggests full verification while tools failed or coverage was missing | M/M | ADR-023 classification, coverage report, banners, "not a certification" statement. Exports: classification, notice, limitations, tool statuses and coverage before the findings in every format; a PDF above 10,000 findings states how many of how many it lists (ADR-035 items 1, 6) |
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
| T-43 | Export outliving or racing its analysis (I) — *Phase 05* | A Discard or a retention expiry lands while an export streams or a PDF child lays it out: the transfer still completes, the child keeps a copy of the results in memory, a new export starts during the purge, an export keeps the analysis past its retention, or a client that left holds the single PDF slot until the timeout | M/M | ADR-035 item 7, §9: one lease per export in the `AnalysisManager`; `purge()` marks the analysis purging and cancels every lease before it drops the results: the stream is aborted (an incomplete transfer, never a truncated file presented as complete) and the PDF child's process group is killed (`SIGKILL`). The lease holds the child's kill from its spawn (`on_spawn`), before any input is sent, so a Discard or an expiry during the start kills it as soon as it is registered, and a child killed by then is sent no input (`EXPORT_CANCELLED`, `410`); a stop callback registered after the cancellation runs at once. Local measurements during review, not validated bounds: once the child is registered (10,000 findings, purge while the input is sent), `SIGKILL` 0.02–0.1 ms after the purge began, `410` after 13–41 ms; a purge that lands during the spawn itself, before `on_spawn` runs, kills the child as soon as the spawn returns, 3.3–6.3 ms after the purge began at 2,000 findings and 15–37 ms at 10,000 (the rest of the spawn's pipe setup), and no byte is written to its stdin; the previous order (kill registered only once `start()` returned) left the child unregistered for the whole start, 1.5–2.5 s. A cancelled start kills the child. New exports `410` during the purge, `404` after; an export never extends the retention; the connection is probed every 0.5 s during the PDF layout and a client that left gets its child killed. Exports are built on request and streamed (`Cache-Control: no-store`, `attachment`), never written to a file: child `RLIMIT_FSIZE` 0, read-only root filesystems, nginx `proxy_buffering off`. **Residual:** a downloaded copy is the user's responsibility (§9); the memory of the killed child and of the API is not scrubbed (RR-4). Two cases, measured during review and not reproduced by a test in the repository, both decided by the owner on 2026-12-09 (§6 below: RR-10 not accepted as it is, its hardening to be implemented in Phase 07 and not applied yet; RR-12 accepted with the RUNBOOK §10.3 check): (1) RR-10: with code execution in the renderer (T-44), a grandchild that calls `setsid()` leaves the child's process group, survives the group kill and outlives the export with the print HTML in its memory, reparented to the API (PID 1, [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)) until the container restarts; it is a persistent foothold that keeps the access of T-44 residual (b) while later analyses run, until that restart (derived, not measured; H-35); (2) RR-12: if asyncio fails to register a child it has already started (`pidfd_open` or the epoll registration failing right after a successful `fork`; injected in review, its likelihood not measured), the export answers `500 EXPORT_FAILED` and releases its slot, but that child is unknown to the lease and is left waiting on stdin (VmRSS about 58 MiB) until the container restarts; it is never sent any input, so it holds no report data. Each occurrence holds about 58 MiB of the backend's 512 MiB and one of its 128 pids until that restart, and repeated occurrences accumulate, since the failed export frees its PDF slot (derived, not measured): less memory margin for the API (RR-11) and fewer pids. |
| T-44 | PDF renderer abuse (D, I, E) — *Phase 05* | Attacker-controlled findings (count, text length) make the layout exhaust the backend's 512 MiB, so the OOM killer takes the API with its sessions and results, or its CPU, stalling the single Uvicorn worker that also runs the egress gateway and SSE; repeated or parallel exports; markup that reaches the print HTML makes WeasyPrint fetch a URL from the backend (which has egress), read a local file (`file:///run/secrets/*`, `/proc/self/environ`) into the PDF or decode `data:`; a memory-safety defect in the renderer (WeasyPrint, Pango, HarfBuzz, fontTools) reachable through finding text runs code in the child, which shares the backend container with the API | M/H | ADR-035 items 5, 6, 8, SECURITY §5.5–5.6: WeasyPrint only in a child process per export, started as `choom -n 1000 -- prlimit --fsize=0 --core=0 --cpu=150 --nofile=256 --as=4294967296 -- python -P -m app.reporting.pdf_child` (util-linux 2.41.5 from the image's Debian base, VERSIONS.md): the OOM score and the rlimits (soft = hard) apply from `exec`, no Python code runs between `fork` and `exec` (no `preexec_fn`), `-P` keeps `/` off `sys.path`. The child sets the same values again (`confine()`) before any third-party code loads and before it reads its input; without `CAP_SYS_RESOURCE` it cannot raise them. Pipes only (stderr discarded), allowlisted environment (no secret, no proxy, `HOME=/nonexistent`), own session and process group, `cwd /`, 120 s wall-clock timeout. `oom_score_adj` 1000 makes the child the OOM killer's preferred victim, not a guaranteed one (residual). Fail closed: a `fork` or `exec` the system refuses (pids limit, memory, a missing wrapper), a failing wrapper or a failing `confine()` fails the export (`500 EXPORT_FAILED`, JSON error) and leaves no child (exception: a child that asyncio fails to register after the spawn, T-43 residual (2), RR-12); the export lease can kill the child from its spawn, before any input is sent (T-43). Deny-all URL fetcher without any URL handler: every resource reference (`http:`, `file:`, `data:`) raises `FatalURLFetchingError` and aborts the render; under `RLIMIT_FSIZE` 0 an `@font-face` rule already fails when WeasyPrint creates its temporary directory, before any fetch. The templates reference no resource and put untrusted text only in escaped element content (T-11). At most 10,000 findings per PDF (one paragraph each; the report orders the findings itself by severity, path and line, so the most severe are kept; a banner states how many of how many), rule appendix 300 × 600 characters, print HTML ≤ 256 MiB. At most 4 exports at once, 1 PDF (`429 EXPORT_BUSY`); rate limit `exports` 20/min, burst 10. **Residual** (RR-10 and RR-11 in §6 below; owner, 2026-12-09: RR-10 not accepted as it is, RR-11 accepted with a condition; ADR-035, approved). (a) Memory (RR-11): the child shares the backend's 512 MiB; the margin of a 10,000-finding PDF is measured, not validated: small in CI (77–78 MiB) and gone locally, where repeated 10,000-finding renders in one long-lived container brought the cumulative peak to the limit, with 54 limit hits and no OOM kill (not gate evidence; H-33, ADR-035 item 11). Even without a compromise the preference is not absolute: when the API alone holds about the whole limit, its RSS and page tables can outweigh the child's +1000 adjustment in the kernel's badness score ([`/proc` §3.1](https://docs.kernel.org/filesystems/proc.html)). Local measurements during review, not validated bounds: the API was OOM-killed in 4 of 38 runs with about 0.8–1.5 MiB free before the spawn and the child already at 1000, in 0 of 74 runs with 2 MiB free or more (the previous `preexec_fn` launch: 18 of 18 at about 1 MiB); event-loop stalls of 0.1–0.5 s injected during the spawn made no difference with this launch. (b) Code execution in the renderer (RR-10; it needs a defect reachable through text: one bundled font, no image) runs as the API's uid 10001 in every namespace of the backend container, with the backend's networks and address (the fetcher, not the network, stops a fetch) and its deployment secrets. Derived from `deploy/compose.yaml`, `deploy/scripts/bootstrap.sh` and the backend Dockerfile, not measured (H-35): `/run/secrets/*` (SonarQube admin password, worker secret, GitHub and Entra client secrets) are readable in the shared mount namespace (mode 0444; the optional client secrets 0644); the ADR-027 peer checks cannot tell the child from the API (shared network namespace), so with the worker secret it can call the scanner's internal API as the backend, and with the SonarQube admin password it can administer SonarQube on `core`; `egress` is a non-internal bridge, so it has direct outbound Internet access and can send out the print HTML (every finding the PDF lists) and the secrets it reads. Measured during review with code injected at the child's Python start (ad-hoc harness, not in the repository): it can lower its own `oom_score_adj` to 0, the floor the runtime set (-1 refused), and raise the API's to 1000: lowering its own score made the API the OOM victim when the API was the larger process, and raising the API's too did so with a smaller API; lower the API's hard limits for good through [prlimit(2)](https://man7.org/linux/man-pages/man2/prlimit.2.html) (NOFILE measured), and an `RLIMIT_CPU` set that way made the kernel SIGKILL the API (PID 1, exit 137) although a SIGKILL the child sends to PID 1 is dropped ([pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)); SIGTERM reaches Uvicorn's handler (shutdown, in-memory results lost); after either kill the backend container restarts (`restart: unless-stopped`; derived, not measured, H-35); read `/proc/<API>/environ` (the compose file puts no secret there), while `/proc/<API>/mem` was refused only because the host's [Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html) `ptrace_scope` is 1 (readable at 0: derived, not measured, H-35); read and truncate the API's files in the shared `/tmp` and create empty files, directories, symlinks and FIFOs there (writing data fails, `EFBIG`); connect to the API's loopback listener; fork 124 processes before `EAGAIN`, after which the API could not start threads; and leave the process group with `setsid()`, a grandchild that keeps this access while later analyses run, until the container restarts (T-43 residual (1)). Options presented to the owner (RR-10, RR-11), none implemented yet (each changes a security control or needs an ADR; on 2026-12-09 the owner chose the `prctl`, orphan-sweep and Landlock options for Phase 07, with their own ADR and tests, and did not choose `oom_score_adj`): `prctl(PR_SET_DUMPABLE, 0)` in the API at startup (in review it closed the score write, `environ` and `mem`, not `prlimit`, `/tmp`, loopback or the pids limit); an orphan sweep by the API (PID 1) after each PDF job; compose `oom_score_adj: -500` for the backend (in review it closed gap (a), 16 of 16 runs, but it changes host-level OOM ordering, and a compromised child could lower itself to -500 too); the PDF child under the ADR-029 Landlock launcher (not measured; H-34: it would restrict signals, ptrace, filesystem access and TCP for the child, but not `prlimit(2)` on the API or the cgroup pids limit). A separate uid needs `CAP_SETUID` or a setuid helper, which the hardening forbids. |
| T-45 | Bidirectional-text spoofing in reports (S, T) — *Phase 05, open* | Attacker-controlled finding titles, messages, file paths or rule IDs carry Unicode bidirectional controls (U+202A…U+202E, U+2066…U+2069) or other invisible formatting characters, so a path, title or severity reads differently in the HTML or PDF export (and later in the UI) than its logical content ("Trojan Source", CVE-2021-42574), and misleads triage | L/M | **Open: not mitigated in Phase 05.** Text is escaped and rendered verbatim: nothing executes (ST-XSS-02, whose corpus includes U+202E/U+202C), but the display order is not neutralized. The JSON export keeps the exact code points. To review in Phase 06 (UI) and Phase 07 (threat-model walkthrough); candidates, each to be verified per renderer: show these code points as visible escapes, or isolate every untrusted value (`<bdi>`, `unicode-bidi: isolate`). |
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
| T-11 (Phase 05 status) | Exports: Jinja2 autoescape with `StrictUndefined`, untrusted values only in element content, no script, no `style` attribute, no URL; CSP meta element (`default-src 'none'`, the stylesheet allowed by its hash); `https:`-only references printed as text; the findings API returns only `https:` references, like the exports; deny-all PDF fetcher aborting the render — *implemented for the HTML and PDF exports*; the UI (ST-XSS-01) is Phase 06 | ST-XSS-02…04: `backend/tests/test_report_xss.py`, `test_reporting.py`; ST-XSS-04 for the findings API: `test_report_api.py` (only the `https://` references of each finding, in order and once; the retained findings unchanged); `report_check.py` stage 1 (one CSP meta, no script, both languages, on the running stack) |
| T-12 (Phase 05 status) | Exports from the masked model, scrubbed again; per-kind source descriptor without a credential field; SonarQube links dropped — *implemented* | ST-SEC-02: `test_reporting.py` (canaries masked in the JSON, the HTML and the print HTML); ST-SEC-01: `test_reporting.py` (source descriptor); `report_check.py` stage 1 (no SonarQube link in the JSON export) |
| T-20 (Phase 05 status) | Classification, notice, limitations, tool statuses and coverage before the findings in the JSON, HTML and PDF exports; completeness stated honestly; findings ordered by the report itself (severity, path, line), whatever order the analysis holds them in; PDF cap banner above 10,000 findings; the vulnerability DB's schema version, date, download time, digest, age and staleness in the HTML and PDF, en and pt-BR (FR-RES-07) — *implemented for the exports*; the UI is Phase 06 | FT-COV-03: `test_reporting.py` (JSON field order, HTML and print HTML order), `test_report_xss.py` (PDF, laid-out text in page order); `test_reporting.py`: completeness wording; report order for findings stored in other orders (report, JSON, HTML, print HTML); the PDF cap with its banner (cap lowered to 5: the 5 most severe after one banner naming 5 of 12, also for findings stored out of order; no banner at or under the cap; the HTML lists all 12); run metadata and vulnerability-DB rows in both languages, unknown DB values printed as `-`; `test_report_api.py` (the same rows in the HTML export served by the route and in the print HTML of its PDF export); `report_check.py` stage 1 (the served summary carries the classification, notice, limitations, tools and coverage). The banner is checked in the print HTML (the PDF's only input), not in a laid-out PDF of more than 10,000 findings. |
| T-43 | Export leases cancelled by every purge, child kill registered at the spawn, immediate child kill, `410`/`404`, client-gone probe, no retention extension, streamed and never stored — *implemented* | `backend/tests/test_report_api.py`: purge during a JSON or HTML stream and during a PDF layout (the purge itself kills the child, `410`); a Discard while `start()` still sends the input of 2,000 findings to a child held before its entry point (`SIGKILL` to the child's group within 0.5 s of the discard, death within 2 s, `410` caused by `EXPORT_CANCELLED`, no stdin write after the discard began, nothing left in the group or in `/proc`); an expiry between the spawn and `on_spawn` (no stdin write at all, `410`); `PdfJob.start` sends no input to a child killed at its spawn; a purge after the input was sent and before `start()` returns; a cancelled start kills the child; a client gone before the first byte (child killed, slot and lease freed) and after the first chunk (`SIGKILL` to the child's group, nothing left in it); the server cancelling the stream (Starlette under ASGI spec 2.3: child killed before the app returns, the body never presented as complete); `410` after a discard; retention unchanged; the process probes see a live child (positive control); no file opened for writing by the API during JSON, HTML and PDF exports (audit hook, with positive controls); the child cannot write data into a file (`File too large`, the file stays absent or empty). `report_check.py` stages 2–5 (no file in the backend or nginx tmpfs, read-only root filesystems, client gone during the layout, discard and expiry during a PDF: not delivered complete, no child left, later export `404`/`410`). Stage 5 (since `5be7ff9`) starts the render (render time of stage 2 − 5 s)/2 before the expiry, within 1.5–6 s, and asserts from the backend log that the retention pass found the export in progress; an attempt where the pass (every 5 s) landed outside the layout is repeated, at most three attempts, only when the timing explains it (the render ended first and the analysis was gone within one pass + 2 s of the expiry, or the pass came before the PDF child was seen, found the export in progress and the export was not delivered complete), never counts as a pass, and the last attempt is checked as it is. Stages 4 and 5 do not assert that the interrupted download ended promptly after the purge (the child killed rather than left to finish); the in-process tests above cover the kill. Local runs on the current launch, not CI (six runs, 2026-12-09, development workstation, test overlay; all six on the same images, runs 3–6 after a host reboot, in the same restarted backend container, runs 5 and 6 with the stage-5 fix): no PDF child was left 1.6 s, 2.3 s, 2.3 s, 1.5 s, 1.7 s and 1.5 s after the client left; the exports interrupted by a discard or an expiry answered `410`, were not delivered complete and left no child; in runs 5 and 6 the backend log showed that the purge found the export in progress. Observed in Phase 05 (the owner decided on 2026-12-09 that retention fails closed at the expiry; this is to be implemented on the Phase 06 branch under a new ADR-036 and is not implemented yet): the purge, not `retention_expires_at`, is the boundary; an expired analysis (results and exports) stays served until the next retention pass, up to about 5 s after the expiry plus the time the passes spend purging other analyses (within FR-RET-01); in heavy-tests run 48367007105 a complete PDF was delivered 3.3 s after the expiry. Not tested in the repository: the `setsid()` escape and the watcher-registration orphan (T-43 residual in §4 above, RR-10 and RR-12; review measurements only). CI on commit `ab06d52`: the fast CI and every heavy group green ([Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §6.1). On commit `3ee9225` (documentation only, run 48367007105) stage 5 failed: that runner rendered the PDF in about 10 s, so the export ended before the first retention pass after the expiry and was delivered complete. A test defect (the harness's timing assumption), fixed in `5be7ff9` (that report, §10.15); on the gate commit `684d09d` stage 5 passed on its first attempt in both `test-int` runs (heavy-tests runs 48383551116 and 48385449012). |
| T-44 | PDF child started through `choom` and `prlimit` (OOM score and rlimits from `exec`), confined again before any third-party code, fail closed; deny-all fetcher aborting the render; PDF and input caps; export concurrency and rate limits — *implemented* | ST-XSS-03: `test_report_xss.py` (a hostile report renders with no fetch attempt, no socket and no active content anywhere in the file: the PDF inspector inflates Flate streams and object streams, decodes literal, hexadecimal and UTF-16BE strings, searches the bytes after a stream's zlib end and lists any stream it cannot read, with positive controls on WeasyPrint's own output; `http:`, `file:` and `data:` references abort the render; URLs, bare URL words included, are printed as text, never linked); `test_report_api.py` (the production command fetches nothing: an image, a `file:` stylesheet and an `@font-face` rule fail, and a local listener gets no connection). Launch and confinement, `test_report_api.py`: the exact production argv with no `preexec_fn`, piped stdin and stdout, stderr discarded, the allowlisted environment, `cwd /` and a new session; the child as started runs `python -P -m app.reporting.pdf_child` with OOM score 1000, the five limits soft = hard, its own session and group and exactly the allowlisted environment (read from `/proc`); the score and the limits already hold at the first observation of Python in the child, before any platform code runs; in a direct run without the wrappers, `confine()` completes before any third-party module or native library of the renderer loads and before the input is read; `RLIMIT_FSIZE` 0 stops a write (set by `confine()` or by the wrappers alone). Fail closed, `test_report_api.py`: `choom` missing, `prlimit` failing or missing (also while a large input is sent), a refused spawn (`EAGAIN`: JSON `500 EXPORT_FAILED` through the route), each step of `confine()` refused (exit 1, nothing read, the renderer never imported) and `confine()` failing in the export path. Limits, `test_report_api.py`: rate limit `exports` exactly 20 per minute, burst 10, drawn from that bucket only; at most 4 exports; 1 PDF, during a 10,000-finding layout and after the first chunk; timeout, input cap in the parent and in the child, killed child. `test_reporting.py`: the PDF finding cap with its banner, the 300-entry rule appendix and the 600-character description cut (print HTML). PT-06: `report_check.py` stage 2 (time, cgroup `memory.peak`, no OOM kill, no child left). Not tested in the repository: the OOM kill at the memory limit and which process the kernel picks (H-33, RR-11; review measurements only), the CPU, address-space and open-file limits being reached (checked only as set), and the residual risks of a compromised child (T-44 residual in §4 above, RR-10; review measurements only, H-35 derived). Local measurements on the current launch (2026-12-09, development workstation: Docker Desktop on WSL2, Docker VM 4.73 GiB), not validated bounds (H-33): one CPU, four runs, render 34.6 s (the first run; its cause is not established), 19.9 s, 20.5 s and 23.1 s, child peak RSS 309 MiB, parent 114 MiB; running stack, six runs, 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s, `memory.peak` (cumulative since the container started, page cache included, up to two 10,000-finding analyses retained) 461 MiB, 481 MiB, 487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB, no OOM kill. Runs 3–6 ran after a host reboot, in the same restarted backend container, so each of their peaks covers the earlier ones; all six used the same images, whose backend code equals commit `ab06d52` except docstrings and comments in `backend/app/reporting/pdf.py`. Locally the margin is gone: run 6's stage-2 reading showed the cumulative peak at the limit, with 54 limit hits (`memory.events` `max`) and no OOM kill (an environment failure of that check on a long-lived container, not gate evidence, but evidence for H-33 and RR-11). CI on commit `ab06d52`: the fast CI and every heavy group green ([Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §6.1); in the `int` group (heavy-tests runs 48315991609 and 48317876620, GitHub-hosted runner, 4 CPUs, 15 GiB), PDF in 16.6 s in both runs, `memory.peak` 434 MiB and 435 MiB of 512 MiB, no OOM kill. On commit `3ee9225` (run 48367007105): 9.6 s, 435 MiB, no OOM kill (that `int` job failed in stage 5, a test defect: T-43 row). On the gate commit `684d09d` (heavy-tests runs 48383551116 and 48385449012): 9.8 s and 10.2 s, `memory.peak` 435 MiB of 512 MiB, no OOM kill. |
| T-45 | None yet (open, Phase 06/07 review) | None. ST-XSS-02 shows that the characters are escaped, not that they are neutralized. |
| T-26 | ADR-025, nginx configuration | `make net-check` (frontend egress reported), H-26 |

## 6. Residual risks — individual assessment (owner decision required per risk, P-04)

Probability (P) and impact (I): L/M/H. **Owner decisions recorded 2026-12-07** (Phase 00 final approval). Each
condition below is binding: a deployment that does not meet it is outside the accepted risk. Later risks carry their
own date: RR-9 was accepted on 2026-12-08; on 2026-12-09 the owner accepted RR-11 and RR-12 with their conditions
and did not accept RR-10 as it is (its hardening is Phase 07 work, not applied yet).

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

### RR-10 — Compromised PDF renderer in the backend container *(Phase 05, not accepted as it is, owner 2026-12-09)*
- **Description:** code execution inside the PDF child (T-44 residual (b), T-43 residual (1)), for example through a
  memory-safety defect in WeasyPrint, Pango, HarfBuzz or fontTools reached through finding text, runs as the API's
  uid (10001) in every namespace of the backend container. The T-44 controls bound a renderer that behaves; they do
  not isolate one that runs injected code.
  - Measured during review with code injected at the child's Python start (ad-hoc harness, not in the repository;
    local measurements, not validated bounds): it can make the API the OOM victim (its own `oom_score_adj` back to 0,
    the API's raised to 1000); lower the API's hard rlimits for good through `prlimit(2)`, and kill the API (PID 1)
    with an `RLIMIT_CPU` limit or stop it with `SIGTERM`; read `/proc/<API>/environ`; read and truncate the API's
    files in `/tmp`; connect to the API's loopback listener; fork until the pids limit is reached, after which the
    API cannot start threads; and leave the process group with a `setsid()` grandchild that survives the export's
    kill.
  - Derived from `deploy/compose.yaml`, `deploy/scripts/bootstrap.sh`, the backend Dockerfile and the kernel
    documentation, not measured (H-35): it can read `/run/secrets/*` (SonarQube admin password, worker secret, GitHub
    and Entra client secrets); call the scanner's internal API as the backend, since the ADR-027 peer checks cannot
    tell it from the API, and administer SonarQube on `core`; read `/proc/<API>/mem` on a host at Yama `ptrace_scope`
    0; and reach the Internet directly through the non-internal `egress` bridge, so it can send out the print HTML
    and those secrets. The `setsid()` grandchild keeps this access while later analyses run, until the container
    restarts. Killing the API restarts the container without its sessions and retained results.
- **P: Low.** It needs a memory-safety defect in the renderer reachable through finding text, which the author of an
  analysed repository controls: one bundled font, no image, every resource reference aborts the render, untrusted
  text only in escaped element content.
- **I: High.** The backend's deployment secrets (AS-4), the scanner's worker API and SonarQube administration, the
  findings of the analysis (AS-3) sent out directly, the API's availability and, at `ptrace_scope` 0, the provider
  tokens in its memory (AS-1).
- **Mitigation (implemented, T-44):** a child process per export, started through `choom` and `prlimit` and confined
  again before any third-party code loads; deny-all URL fetcher; allowlisted environment without secrets; its own
  session and process group, killed by every purge; PDF and input caps, 1 PDF at a time; no capabilities,
  `no-new-privileges`, read-only root filesystem.
- **Owner options (ADR-035 options 1, 2, 3 and 5, renumbered; none applied yet; the owner chose 2–4, see below):**
  1. accept the risk as documented;
  2. `prctl(PR_SET_DUMPABLE, 0)` in the API at startup, as the scanner worker does: in review it closed the API's
     score write, `environ` and `mem` to the child, not `prlimit(2)`, `/tmp`, the loopback or the pids limit;
  3. an orphan sweep by the API (PID 1, to which escaped descendants are reparented) after each PDF job, against the
     `setsid()` escape; it needs its own negative test;
  4. the PDF child under the ADR-029 Landlock launcher (H-34, not measured): signals, ptrace, filesystem access and
     TCP restricted for the child, not `prlimit(2)` on the API or the cgroup pids limit.

  `oom_score_adj: -500` for the backend (RR-11) does not help here: a compromised child can lower its own score to
  -500 too. A separate uid needs `CAP_SETUID` or a setuid helper, which the hardening forbids.
- **Recommendation:** do not accept as is. Option 2 closed the score write, `environ` and `mem` in review; option 3
  would end the `setsid()` escape at the end of each PDF job (not measured). Only option 4 would also keep the child
  from the secrets, `/tmp` and TCP connections, direct egress included (H-34, to be verified). What none of them
  covers (`prlimit(2)` on the API, the pids limit and, under H-34, non-TCP traffic through `egress`, as in T-30's
  UDP residual) needs the owner's explicit acceptance.
- **Owner decision:** **not accepted as it is** (2026-12-09). Options 2, 3 and 4 above (ADR-035 options 2, 3 and 5:
  `prctl(PR_SET_DUMPABLE, 0)` in the API, the orphan sweep after each PDF job, the PDF child under the ADR-029
  Landlock launcher, the last one subject to H-34) are to be implemented in Phase 07, with their own ADR and tests.
  Until then none of them is applied and the risk stands as described. What they do not cover is to be decided with
  the Phase 07 ADR; it is not accepted.

### RR-11 — The API can still be the OOM victim at the backend's memory limit *(Phase 05, accepted 2026-12-09)*
- **Description:** the PDF child shares the backend's 512 MiB with the API (T-44 residual (a), H-33). At
  `oom_score_adj` 1000 from its `exec` it is the OOM killer's preferred victim, not a guaranteed one: the kernel weighs
  each process by its resident pages and page tables plus the points its `oom_score_adj` adds (1000 adds about the
  whole limit in pages; [`/proc` §3.1](https://docs.kernel.org/filesystems/proc.html)), so an API that alone holds
  about the whole limit can outweigh a small child. The API is then killed: the sessions, provider tokens and
  retained results it held in memory are lost, and the container restarts (derived, not measured; H-35). Local
  measurements during review (ad-hoc harness, not validated bounds): the API was killed in 4 of 38 runs with about
  0.8–1.5 MiB free before the spawn and the child already at 1000, in none of 74 runs with 2 MiB free or more. The
  margin of a 10,000-finding PDF itself is small in CI (77–78 MiB) and gone locally: repeated 10,000-finding renders
  in one long-lived container brought the cumulative peak to the limit, with 54 limit hits and no OOM kill (not gate
  evidence; T-44, H-33; [Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.15). A
  compromised child can make the API the victim without these conditions (RR-10).
- **P: Low.** It needs the API alone to hold about the whole 512 MiB when a PDF export starts.
- **I: Medium.** Availability and the in-memory state (sessions, retained results of up to 60 minutes); no data
  leaves the platform.
- **Mitigation (implemented, T-44):** OOM score 1000 from `exec` (the previous `preexec_fn` launch lost the API in
  18 of 18 runs at about 1 MiB free); at most 10,000 findings per PDF and 256 MiB of print HTML; 1 PDF at a time; the
  child's memory is returned when it exits; the HTML and JSON exports remain for large analyses (RUNBOOK §10.3).
- **Owner options (ADR-035 consequences; none applied, each needs the owner's approval):** accept; raise the
  backend's `mem_limit` (ARCHITECTURE §12, within the ≤ 6 GiB stack peak); lower the PDF cap; a chunked render
  merged with `pypdf` (a new dependency); `oom_score_adj: -500` for the backend container (the child was killed in
  16 of 16 runs at about 1–1.7 MiB free in review, but it changes the host-level OOM order against the other
  containers, and a compromised child could lower its own score to -500 too).
- **Recommendation:** accept, on condition that H-33 holds on the reference host; if it does not, raise the backend's
  `mem_limit` first, which widens the margin without changing the host-level OOM order.
- **Owner decision:** **accepted with condition** (2026-12-09): H-33 holds on the reference host, measured in
  Phase 08. No compose change until then: the backend's `mem_limit` and its OOM score stay as they are. If H-33
  fails there, the risk returns to the owner with the options above.

### RR-12 — Unregistered PDF child left until the backend restarts *(Phase 05, accepted by the owner 2026-12-09)*
- **Description:** if asyncio fails to register a PDF child it has already started (`pidfd_open` or the epoll
  registration of its child watcher failing right after a successful `fork`), the export answers
  `500 EXPORT_FAILED` and frees its PDF slot, but the child is neither killed nor known to the export lease, so no
  purge can kill it (T-43 residual (2)). It waits on stdin, which the API still holds open, until the container
  restarts. Injected in review, not observed otherwise (local measurements, not validated bounds): about 58 MiB
  resident, unchanged from 6 s to 56 s after the failure. It is never sent any input, so it holds no report data.
  Each occurrence holds about 58 MiB of the backend's 512 MiB and one of its 128 pids until the restart; repeated
  occurrences accumulate, since the failed export frees its slot (derived, not measured), which narrows the API's
  memory margin (RR-11) and its pids.
- **P: Low.** The registration must fail right after a successful `fork`. `EMFILE` is unlikely (the spawn has just
  closed descriptors); `ENOMEM` or `ENFILE` under the backend's limits was not measured.
- **I: Low.** No report data; memory and pids until the restart, more if it recurs.
- **Mitigation:** none in the code. The operator can list the PDF children and restart the backend when one is left
  (RUNBOOK §10.3, PDF children); the restart also drops the sessions and the retained analyses.
- **Owner options (ADR-035 consequences; none applied):** accept with the RUNBOOK check; the orphan sweep of RR-10
  option 3 (the child's parent is the API, so a sweep after each PDF job, failed ones included, would find it; not
  measured).
- **Recommendation:** accept with the RUNBOOK check; if the owner chooses the orphan sweep for RR-10, its negative
  test should cover this case too.
- **Owner decision:** **accepted** (2026-12-09), with the RUNBOOK §10.3 check (list the PDF children, restart the
  backend when one is left). The owner chose the orphan sweep for RR-10 (Phase 07, not applied yet): its negative
  test is to cover this case too.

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
| RR-10 | Compromised PDF renderer in the backend container | L | H | Do not accept as is: RR-10 options 2–4 (ADR-035 options 2, 3 and 5; the Landlock option subject to H-34), the remainder accepted explicitly | **Not accepted as it is** (2026-12-09): RR-10 options 2–4 are to be implemented in Phase 07 with their own ADR and tests, not applied yet; until then the risk stands, and what they do not cover is to be decided with the Phase 07 ADR |
| RR-11 | API still the OOM victim at the backend's memory limit | L | M | Accept on condition that H-33 holds on the reference host | **Accepted with condition:** H-33 holds on the reference host (Phase 08); no compose change until then |
| RR-12 | Unregistered PDF child left until the backend restarts | L | L | Accept with the RUNBOOK §10.3 check | **Accepted with condition:** the RUNBOOK §10.3 check for a PDF child left behind |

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
| 2026-12-08 | 05 | ADR-035 proposed. New data flows: browser → nginx (`proxy_buffering off`) → backend query routes (`/api/analyses/{id}/summary`, `/findings`, `/tools/{tool}`, `/api/report-schema/v1`) and export routes (`/api/analyses/{id}/export/{json,html,pdf}`: built on request from the in-memory results, streamed with `Cache-Control: no-store` and `attachment`, never stored), all GETs under the ADR-024 read guards; backend → PDF child process over pipes (print HTML on stdin, PDF on stdout) → the same stream. T-11, T-12 and T-20 controls implemented for the exports (the UI parts of T-11 and T-20 are Phase 06). New T-43 (export outliving or racing its analysis), T-44 (PDF renderer abuse), T-45 (bidirectional-text spoofing, open for the Phase 06/07 review). Residual-risk decisions unchanged. |
| 2026-12-09 | 05 (review) | No new data flow. T-43: the export lease holds the PDF child's kill from its spawn, before any input is sent; residual cases added (a `setsid()` grandchild of a compromised child; a child that asyncio fails to register, left without input). T-44: the child is started through util-linux `choom` and `prlimit` (OOM score and rlimits from `exec`, no `preexec_fn`, `-P`) and confines itself again before any third-party code; STRIDE E added; the OOM preference stated as preferred, not guaranteed; the residual risks of code execution in the renderer listed with the review measurements (ad-hoc harnesses, not in the repository, not validated bounds) and the owner's options, none implemented; their derived consequences (secrets readable, the scanner's worker API and SonarQube administration reachable as the backend, direct Internet egress through `egress`) stated as H-35, the Landlock-launcher option as H-34. T-43: the kill timing given for a registered child and for a purge during the spawn; the unregistered child's accumulation. T-11: the findings API returns only `https:` references (ST-XSS-04). T-20: findings ordered by the report itself; vulnerability-DB rows in the HTML and PDF (FR-RES-07); the PDF cap banner now tested in the print HTML. §5 test mappings of T-11, T-20, T-43 and T-44 updated (PT-06), with what stays untested. T-45 unchanged. RR-10…RR-12 presented, owner decision pending. |
| 2026-12-09 | 05 (gate) | Phase 05 gate approved by the owner; PR #2 merged 2026-12-10. ADR-035 approved as proposed. RR-10 not accepted as it is: ADR-035 options 2, 3 and 5 are to be implemented in Phase 07 with their own ADR and tests, not applied yet. RR-11 accepted on condition that H-33 holds on the reference host (Phase 08). RR-12 accepted with the RUNBOOK §10.3 check. T-45 stays open: its deferral is not confirmed. |
