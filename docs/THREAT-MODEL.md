# Threat Model

> Status: **Phase 00 — final review revision (2026-12-07)**. Method: STRIDE per data flow, Likelihood/Impact
> (L/M/H). **Controls are designed, not validated.** §5 maps every threat to its controls and tests
> (test IDs in [TESTING-STRATEGY.md](TESTING-STRATEGY.md)).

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
| T-06 | Symlink exfiltration of container secrets (I) | Repository symlink → `/run/secrets/*`, `/proc/self/environ` | M/H | `core.symlinks=false`, extractor rejects links, local copy skips links. Scanner tool processes cannot read the worker secret (H-23). Sonar token only in the SonarScanner env. |
| T-07 | Repository-controlled tool config (T, I) | `sonar.host.url` → attacker (token + code exfiltration). Permissive `.gitleaks.toml`, `.checkov.yaml`, `.trivyignore` | H/H | ADR-018 (platform cwd, explicit config, CLI overrides). **Plus ADR-021: no egress during scans**. Project-scoped Sonar token. |
| T-08 | Code execution via tools (E) | Hooks, LFS filters, fsmonitor, Terraform module download, Helm/Kustomize remote fetch, builds | M/H | §5.2 hardened git, §5.4 no builds, Checkov without helm/kustomize, external modules off |
| T-09 | Parser exploit in a tool or git (E) | Crafted file → RCE in the scanner | L/H | Container isolation, **no internet route**, no long-lived tokens in the scanner, prompt patching. Residual RR-1. |
| T-10 | DNS rebinding / CSRF against the local service (S, I) | Malicious site drives `/api` | M/H | ADR-024: Host allowlist, Origin/Sec-Fetch checks, custom header, JSON or controlled multipart, no CORS |
| T-11 | Stored XSS via findings (T, E) | Script in file names, messages, snippets | H/M | React escaping, CSP, Jinja2 autoescape, scriptless HTML, deny-all PDF fetcher, `https:`-only links |
| T-12 | Token leakage (I) | Logs, URLs, argv, errors, reports, storage | M/H | §4, §7. Canary tests. |
| T-13 | Over-privileged provider access (E) | Write scopes misused | L/H | GitHub App `Contents/Metadata: read`. Entra `vso.profile`+`vso.code` only, no `user_impersonation`. Read-only client allowlist. |
| T-14 | SonarQube exposure (I, E) | Default admin, anonymous access beyond the boundary, rogue analysis | M/M | Admin rotated at bootstrap. No host port. No egress. Anonymous read only on public `dsp-*`. Anonymous cannot analyse (CB ≥ 26.10). Reachable only inside the trust boundary. |
| T-15 | Data remanence (I) | Recover deleted code from disk, WAL, ES segments, swap, logs | M/M | ADR-022 tmpfs, `memswap_limit`, log policy, reset, FDE. Residual RR-3/RR-7. |
| T-16 | Supply-chain compromise (T, E) | Tampered tool release (Trivy 2026) | M/H | Digests, checksums, signatures, blocked versions, reviewed updates, scanner isolation limits the blast radius |
| T-17 | Resource exhaustion (D) | Huge repository, pathological inputs | M/L | Limits, timeouts, tmpfs capacity, single-slot lock, finding cap |
| T-18 | Unauthorized remote access (S, I) | Port 3000 exposed on a VPS | M/H | Loopback binding, SSH tunnel only, `compose.remote.yaml` guard, NSG/firewall |
| T-19 | OAuth flow attacks (S) | Login CSRF, code injection, open redirect | L/M | ADR-024 callback controls, `state`+PKCE, fixed redirects, session rotation |
| T-20 | Misleading completeness (R, T) | A report suggests full verification while tools failed or coverage was missing | M/M | ADR-023 classification, coverage report, banners, "not a certification" statement |
| T-21 | Results tampering by a compromised scanner (T) | Exploited tool reports "no findings" | L/M | Isolation. Anomaly warnings (implausible durations). Residual. |
| T-22 | Egress gateway abuse (E, I) | Scanner (or another container) uses the gateway outside a window, or to an internal target | M/H | Default deny. Windows opened only by backend state. Source-IP and per-window token checks. IP class blocking. Invariant: no window during `SCANNING`. |
| T-23 | Exfiltration during the acquisition window (I) | Exploited git sends data to the allowed (attacker) host | L/M | Window limited to one host for ≤ 10 min, only git runs, no other data in the workspace yet. Residual RR-1. |
| T-24 | Upload endpoint CSRF (T) | Cross-site multipart form posts a ZIP | M/M | ADR-024: custom header + Origin + Sec-Fetch-Site required on uploads, `upload_id` bound to the session |

## 5. Threat → control → test traceability

| Threat | Primary controls | Tests (TESTING-STRATEGY) |
|---|---|---|
| T-01, T-02 | Safe extractor, limits | ST-ZIP-01…06 |
| T-03, T-22 | Egress gateway, IP checks | ST-NET-01…07 |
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

## 6. Residual risks (owner sign-off required)

| ID | Residual risk |
|---|---|
| RR-1 | During an acquisition window, a compromised git process could send data to the single allowed host (attacker-controlled for Git URL sources). A compromised scanner can always reach SonarQube on `core`. |
| RR-2 | SonarQube's native UI shows unmasked source code (including secrets) during retention, to anyone inside the trust boundary. |
| RR-3 | If the ADR-022 SonarQube tmpfs target is not feasible (H-02), physical erasure of SonarQube data on disk (PostgreSQL WAL and free pages, Elasticsearch segments, SSD) is not guaranteed. |
| RR-4 | Python cannot scrub memory. Tokens and results are dereferenced, not wiped. |
| RR-5 | Single-user trust model: anyone who reaches the UI (locally, or through the SSH tunnel) has full use of the connected sessions and can browse SonarQube anonymously. |
| RR-6 | Coverage gaps by design (no builds): Java/C#/VB.NET have no SonarQube analysis, Kotlin is reduced, Helm/Kustomize/CDK are not analysed, SCA needs lockfiles. Mitigated by explicit reporting. |
| RR-7 | Host-level memory persistence outside container control: host or WSL2 VM swap used by other processes, hibernation files, crash dumps. |
| RR-8 | Docker log files on host disk could contain metadata (e.g. SonarQube file paths). |

## 7. Review log

| Date | Phase | Change |
|---|---|---|
| 2026-12-07 | 00 | Initial model. |
| 2026-12-07 | 00 (final review) | Added T-20…T-24 (completeness, gateway, acquisition window, upload CSRF). Scanner isolation via ADR-021. tmpfs storage. Traceability table. |
