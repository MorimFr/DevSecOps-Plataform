# Threat Model

> Status: **Draft — Phase 00**. Method: STRIDE per data flow, with likelihood × impact rating
> (L/M/H). Review at every phase gate and whenever a data flow changes. Controls reference
> [SECURITY.md](SECURITY.md).

## 1. System overview

```
[Browser] ──HTTP 127.0.0.1:3000──► [frontend/nginx] ──► [backend] ──HTTPS──► GitHub / Entra / Azure DevOps APIs
                                          │                 │
                                          │                 └──core──► [scanner] ──HTTPS──► Git hosts (clone)
                                          └──► [sonarqube] ◄──core─────────┘           ▲
                                                    │                            Trivy DB refresh (controlled)
                                                [postgres]
                                     [host dirs] ──read-only bind──► [scanner]
```

## 2. Assets

| ID | Asset | Sensitivity |
|---|---|---|
| AS-1 | Provider tokens (GitHub, Entra/ADO), PATs | Critical: access to private code |
| AS-2 | Source code being analysed | High: proprietary code |
| AS-3 | Findings (vulnerabilities, secrets found in code) | High: a roadmap for attackers |
| AS-4 | Deployment secrets (Sonar admin, DB password, OAuth client secrets, worker secret) | High |
| AS-5 | Host integrity (other files, other services, LAN, cloud metadata) | Critical |
| AS-6 | Local directories exposed via the allowlist | High |
| AS-7 | Availability of the platform | Low/Medium |

## 3. Actors

| Actor | Capability |
|---|---|
| **Malicious repository author** | Controls every byte of a repository/archive the user chooses to analyse (most likely attacker). |
| **Malicious website** | Runs JavaScript in the user's browser while the platform is open on `127.0.0.1:3000`. |
| **Network attacker / local LAN** | Can reach exposed ports if misconfigured. |
| **Compromised upstream** | Supplies a tampered tool, image, rule pack or vulnerability DB (e.g. the Trivy 2026 incident). |
| **Unauthorized remote user** | Reaches a remote deployment that lacks an access layer. |
| **Other local user/process on the host** | Reads Docker volumes, `/proc`, logs. |

## 4. Threats

### T-01 Zip Slip: archive writes outside the workspace
- **STRIDE:** Tampering, Elevation. **Flow:** ZIP upload → scanner extraction.
- **Scenario:** an entry `../../etc/...` or a symlink entry followed by a file written through it.
- **Rating:** L=H, I=H.
- **Controls:** custom extractor with path normalization and root containment, symlink/hardlink/device rejection,
  non-root, read-only rootfs (SECURITY §5.1).
- **Tests:** malicious archive corpus (TESTING-STRATEGY §5.1).

### T-02 Zip Bomb / decompression DoS
- **STRIDE:** DoS. **Scenario:** 42.zip-style nested or high-ratio archive, or millions of tiny entries.
- **Rating:** L=M, I=M.
- **Controls:** byte counting during extraction, ratio, entry count, depth limits, no nested extraction, container
  memory/PID limits, extraction timeout.

### T-03 SSRF via Git URL
- **STRIDE:** Information disclosure, Elevation. **Flow:** user Git URL → scanner clone.
- **Scenario:** `https://169.254.169.254/...`, `https://sonarqube:9000/`, `https://10.0.0.5/`, DNS rebinding, HTTP
  redirect to an internal address, `ext::` / `file://` transports.
- **Rating:** L=M, I=H (cloud metadata credentials on Azure/VPS).
- **Controls:** HTTPS-only, IP class blocking, IP pinning (`http.curloptResolve`), redirects disabled, transport
  allowlist, optional host allowlist (SECURITY §5.5). Azure: prefer metadata-endpoint protections and no managed
  identity on the VM unless needed.

### T-04 Command / argument injection
- **STRIDE:** Elevation. **Flow:** branch/ref names, paths, provider-returned names → tool argv.
- **Scenario:** branch named `--upload-pack=touch /tmp/pwn`, or a path starting with `-`, or shell metacharacters.
- **Rating:** L=M, I=H.
- **Controls:** argv-only execution, ref validation, `--` separators, platform-generated identifiers (SECURITY §5.4).

### T-05 Path traversal via local directory selection
- **STRIDE:** Information disclosure. **Scenario:** `alias=src&path=../../../root/.ssh` or a symlink inside the
  allowed directory pointing outside it.
- **Rating:** L=M, I=H.
- **Controls:** alias-based allowlist, read-only mounts, realpath containment, snapshot copy without following
  symlinks (SECURITY §5.3).

### T-06 Symlink exfiltration of container secrets into reports
- **STRIDE:** Information disclosure. **Scenario:** a repository contains a symlink `config.txt → /run/secrets/...`
  or `→ /proc/self/environ`. A tool follows it and the content appears as a "finding snippet" in the report or in
  SonarQube's source viewer.
- **Rating:** L=M, I=H.
- **Controls:** `core.symlinks=false` on clone (symlinks become plain text files). ZIP extraction rejects symlinks.
  Local snapshot skips symlinks. The scanner holds no deployment secrets on disk except the worker secret, which is
  read once at start and the file mount is not readable by tool processes (separate UID or read-then-unlink in tmpfs,
  validated in Phase 01). The Sonar token exists only in the SonarScanner process environment.

### T-07 Repository-controlled tool configuration
- **STRIDE:** Tampering, Information disclosure. **Scenario:** `sonar-project.properties` sets
  `sonar.host.url=https://attacker` so the scanner sends the analysis token and the code to the attacker. Or
  `.gitleaks.toml` allowlists everything, `.checkov.yaml` skips all checks, `.trivyignore` hides CVEs.
- **Rating:** L=H (trivial to do), I=H (token + code exfiltration).
- **Controls:** ADR-018: `cwd` outside the repository, explicit config files, CLI overrides for critical properties,
  `project.settings` pointing to a platform file, a per-analysis Sonar token that can only submit analyses, and
  suppressions reported rather than honored silently. **Residual:** the scanner has internet egress for cloning, so
  the controls above (not the network) are what prevent exfiltration. An egress allowlist proxy is a possible
  hardening step after v1.0.

### T-08 Malicious code execution through tools
- **STRIDE:** Elevation. **Scenario:** a tool executes repository content (build plugins, package-manager scripts,
  Terraform external module download + provider execution, git hooks, git LFS filters, fsmonitor).
- **Rating:** L=M, I=H.
- **Controls:** no builds, hooks disabled, LFS smudge skipped, fsmonitor off, Checkov external modules disabled, no
  language package installs, pinned tool flags reviewed per adapter. Tools run as non-root in a container without
  capabilities.

### T-09 Exploitation of a parser vulnerability in a tool or git
- **STRIDE:** Elevation. **Scenario:** a crafted file triggers RCE in a parser (YAML/HCL/Java/JS parsers) or in git
  (malicious-repository CVEs).
- **Rating:** L=L, I=H.
- **Controls:** container isolation (non-root, no caps, no socket, read-only rootfs, limited networks), prompt
  patching via the controlled update process, and the scanner holds no long-lived user tokens (ADR-004).
  **Residual:** a compromised scanner could reach SonarQube on `core` and the internet on `egress`, and read the
  current workspace. It could not reach postgres or the backend's memory.

### T-10 DNS rebinding / CSRF against the local service
- **STRIDE:** Spoofing, Information disclosure. **Scenario:** a website the user visits rebinds its hostname to
  127.0.0.1 and calls `/api/...` to start analyses of local directories and read results, or posts a cross-site form
  to start a scan.
- **Rating:** L=M, I=H (the platform has no login by design).
- **Controls:** Host header allowlist (nginx + FastAPI), Origin/`Sec-Fetch-Site` checks, custom request header, JSON
  content type, no CORS, `SameSite=Lax`.

### T-11 Stored XSS through findings
- **STRIDE:** Tampering, Elevation (in the browser). **Scenario:** file names, rule messages or snippets contain
  `<script>` or `javascript:` links, rendered in the UI or the HTML/PDF report.
- **Rating:** L=H, I=M/H (could drive the API from the same origin).
- **Controls:** React text rendering, no `dangerouslySetInnerHTML`, strict CSP, Jinja2 autoescape, scriptless HTML
  report with a CSP meta tag, URL allowlist (`https:` only) for reference links, WeasyPrint with fetches disabled.

### T-12 Token leakage
- **STRIDE:** Information disclosure. **Paths:** logs, error messages, URLs (query strings, referrer), process argv,
  crash dumps, git config files, browser storage, reports.
- **Rating:** L=M, I=H.
- **Controls:** SECURITY §4 and §7. Canary-secret tests across all paths, `Referrer-Policy: no-referrer`, tokens
  never in URLs, `GIT_ASKPASS` via pipe, the env var visible only to the single tool process.

### T-13 Over-privileged provider access
- **STRIDE:** Elevation. **Scenario:** a token with write scopes is misused (by a bug or a compromised component) to
  push code or change settings.
- **Rating:** L=L, I=H.
- **Controls:** GitHub App limited to `Contents: read`/`Metadata: read`. Entra delegated code-read scope. PAT
  guidance: read-only. The backend only calls read endpoints (enforced by a client wrapper allowlist of HTTP methods
  and paths).

### T-14 SonarQube exposure
- **STRIDE:** Information disclosure, Elevation. **Scenario:** default `admin/admin`, anonymous access exposing
  source code to the LAN, an attacker-run analysis polluting projects.
- **Rating:** L=M, I=M.
- **Controls:** admin password rotated at bootstrap. Not published on any host port (only through the frontend proxy
  on loopback). No egress. Anonymous permissions only on `dsp-*` projects (ADR-008). `Execute Analysis` never granted
  to `Anyone`.

### T-15 Data remanence after discard/expiry
- **STRIDE:** Information disclosure. **Scenario:** deleted Sonar data recoverable from PostgreSQL pages/WAL or ES
  segments. Workspace blocks recoverable from disk.
- **Rating:** L=L, I=M.
- **Controls:** project deletion, autovacuum, optional full reset, FDE recommendation. **Accepted residual risk**,
  documented (SECURITY §9).

### T-16 Supply-chain compromise of a tool or image
- **STRIDE:** Tampering, Elevation. **Scenario:** a tampered release (as with Trivy 0.69.4) is pulled during a build.
- **Rating:** L=M (it has happened), I=H.
- **Controls:** digests, checksums, signature verification, a blocked-versions list, no `latest`, reviewed updates,
  and the scanner's network/privilege isolation limits the blast radius.

### T-17 Resource exhaustion
- **STRIDE:** DoS. **Scenario:** a huge repository, pathological regex input for Semgrep, deep IaC trees.
- **Rating:** L=M, I=L.
- **Controls:** per-tool timeouts, rlimits, container limits, size limits, single-slot lock, finding count cap.

### T-18 Unauthorized remote access
- **STRIDE:** Spoofing, Information disclosure. **Scenario:** an operator publishes port 3000 on a VPS without the
  access layer.
- **Rating:** L=M, I=H.
- **Controls:** the Compose file binds to `127.0.0.1`. The remote override refuses to start without the
  `DSP_ACCESS_LAYER_ACK=true` and an allowlisted hostname. The documentation is explicit (SECURITY §12).

### T-19 Session fixation / OAuth flow attacks
- **STRIDE:** Spoofing. **Scenario:** login CSRF (the attacker's account gets connected), code injection, open
  redirect in callback handling.
- **Rating:** L=L, I=M.
- **Controls:** `state` + PKCE, single-use, bound to the session. Exact redirect URIs. No user-controlled
  post-login redirect target. The session ID rotates after a provider connects.

### T-20 Results tampering by a compromised scanner
- **STRIDE:** Tampering, Repudiation. **Scenario:** a malicious repository exploits a tool and makes the scanner
  report "no findings".
- **Rating:** L=L, I=M.
- **Controls:** outside the MVP scope beyond isolation. Reports state tool versions, and anomalies (e.g. a tool
  finishing in an implausibly short time) are surfaced as warnings. Accepted residual risk.

## 5. Residual risks accepted for v1.0 (owner sign-off required)

| ID | Residual risk |
|---|---|
| RR-1 | The scanner has general internet egress for cloning. A fully compromised scanner could exfiltrate the current workspace. |
| RR-2 | The SonarQube native UI shows unmasked source code (incl. secrets) during the retention window. |
| RR-3 | Physical erasure of deleted data in PostgreSQL/Elasticsearch/disk is not guaranteed. |
| RR-4 | Python cannot scrub token memory. Tokens are dereferenced, not wiped. |
| RR-5 | Single-user trust model: anyone who reaches the UI (locally or through the access layer) has full use of the connected sessions. |
| RR-6 | No submodule support. Code in submodules is not analysed (coverage gap, not a security gap). |

## 6. Review log

| Date | Phase | Change |
|---|---|---|
| 2026-12-07 | 00 | Initial model. |
