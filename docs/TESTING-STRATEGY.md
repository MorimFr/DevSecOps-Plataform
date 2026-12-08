# Testing Strategy

> Status: **Phase 04 revision (2026-12-08)**. Test IDs below are referenced by
> [THREAT-MODEL.md](THREAT-MODEL.md) §5 and by the acceptance criteria in
> [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md). Tests run locally and in the project CI (ADR-034, §9): the fast
> checks on every pull request, the heavy groups by manual dispatch.

## 1. Principles

- Security behaviour is tested like functionality: every control has at least one automated negative test.
- Deterministic by default. Unit and contract tests use no network and no real tools. Real tools run in integration and
  E2E only.
- Our own fixtures, never fetched at test time.
- Fake clock for time-based logic.
- A control is reported "validated" only when its tests pass on the implemented code (NFR-SEC-13).

## 2. Test levels

| Level | Scope | Tooling | When |
|---|---|---|---|
| Static | Lint, format, types, Dockerfile lint, secret scan of our repo | Ruff, mypy, ESLint, Prettier, `tsc`, Hadolint, Gitleaks | Every change (`make check`) |
| Unit | Validation, masking, fingerprints, dedup, **classification**, retention, redaction, **gateway policy**, extractor, request guards | pytest, hypothesis, Vitest | Every change |
| Adapter contract | Command snapshots, applicability, **coverage plans**, parsing of golden outputs, error/exit-code classification | pytest + golden files per tool version | Every change |
| Provider contract | GitHub/Azure DevOps API clients against recorded HTTP; OAuth state/PKCE handling | pytest + respx | Every change |
| Integration | Real images and tools on fixture repositories; worker API; SonarQube lifecycle; **network isolation** | pytest + Compose test profile | Before each phase gate (`make test-int`) |
| E2E | Browser journeys over the full stack | Playwright | Phase 06+ gates, release |
| Security | Catalogue in §5 | pytest, Playwright, scripted `docker inspect`, packet/DNS capture, OWASP ZAP baseline | Phase gates (per phase scope), full at Phase 07/08 |
| Performance | NFR-PERF budgets | Scripted runs + `docker stats` | Phase 01 (baseline), Phase 08 |
| Accessibility | axe in both themes, keyboard | @axe-core/playwright | Phase 06, release |

## 3. Coverage floors

| Package | Line (branch reported) |
|---|---|
| `backend/egress`, `backend/analyses` (incl. classification), `backend/sessions`, `backend/providers`, `backend/findings`, `scanner/sources` (acquisition: extractor, git, local copy), `scanner/sandbox` | ≥ 90 % (enforced in the Dockerfile test stages) |
| Other Python packages | ≥ 80 % |
| Frontend | ≥ 70 % (logic hooks/utilities ≥ 85 %) |

## 4. Fixtures

| Fixture | Content | Used by |
|---|---|---|
| `repos/python-clean-locked` | Python + `poetry.lock` + Dockerfile + Terraform | FT-CLS (COMPLETED path) |
| `repos/polyglot-vuln` | Python, JS/TS (with lockfile), Go, Java (Maven `pom.xml`), C#, Kotlin, Dockerfile, Terraform with remote module, K8s YAML, Helm chart, known-vulnerable lockfile entries, fake secrets | Integration, dedup, FT-COV |
| `repos/node-no-lock` | `package.json` only | FT-COV (Trivy LIMITED) |
| `repos/csharp-only` | C# project | FT-COV (SonarQube UNAVAILABLE) |
| `repos/unsupported` | Only binary/image files | FT-CLS (FAILED, no applicable scanner) |
| `repos/hostile-config` | `sonar-project.properties` with an external `sonar.host.url`, permissive `.gitleaks.toml`, `.checkov.yaml`, `.trivyignore`, `.semgrepignore` | ST-CFG |
| `repos/symlinks` | Links to `/etc/passwd`, `/proc/self/environ`, `/run/secrets/*`, `../..` | ST-LINK |
| `repos/hooks` | Hooks, LFS pointers, submodules, `.gitattributes` filters (served by a local test git server) | ST-EXEC |
| `archives/*` | Zip Slip variants, links, bombs (ratio, nested, entry count), encrypted, corrupt, wrong type | ST-ZIP |
| `tool-outputs/<tool>/<version>/*` | Golden outputs incl. empty, error, huge, unicode and HTML-injection strings, "findings found" exit codes | Adapter contract |
| `http/github`, `http/ado` | Recorded API responses (pagination, 401/403/404, rate limits) | Provider contract |

Fake secrets are pattern-valid but obviously fake, and allowlisted by path in our own Gitleaks config.

## 5. Security test catalogue

| ID | Test | Pass criterion |
|---|---|---|
| **ST-ZIP-01** | Zip Slip variants (`../`, absolute, drive letter, backslash, NUL) | All rejected. Sentinel directory unchanged. |
| ST-ZIP-02 | Symlink/hardlink/device entries | Rejected |
| ST-ZIP-03 | Ratio bomb (> 100:1) and nested bomb | Rejected at the threshold. Scanner memory stays under its limit. |
| ST-ZIP-04 | 100,001 entries / 1 GiB + 1 byte extracted / 200 MiB + 1 byte upload | Each rejected exactly past its limit. Each limit accepted at its value. |
| ST-ZIP-05 | Encrypted / corrupt / non-ZIP | Rejected with a clear error |
| ST-ZIP-06 | Intake removal | Intake archive absent after extraction |
| **ST-NET-01** | Scanner direct egress (TCP to a public IP, DNS lookup of an external name) | Both fail at all times (Engine ≥ 26) |
| ST-NET-02 | Scanner egress during `SCANNING` via the gateway | CONNECT refused |
| ST-NET-03 | `hostile-config` with an external `sonar.host.url` | No connection leaves the stack, and the platform `sonar.host.url` is used |
| ST-NET-04 | SSRF matrix through the gateway: loopback, RFC 1918, `169.254.169.254`, CGNAT, `fc00::/7`, IPv4-mapped IPv6, decimal/octal/hex encodings, Docker service names, non-443 ports | All refused |
| ST-NET-05 | DNS rebinding (test resolver flips the answer) | The gateway connects only to the validated IP |
| ST-NET-06 | Acquisition window scope | Only the validated host is reachable, the window closes at acquisition end or after 10 min |
| ST-NET-07 | Gateway access from a non-scanner container, and without the window token | Refused |
| ST-NET-08 | Not a generic proxy: absolute-URI `GET http://…`, `POST`, other methods, ports ≠ 443, `CONNECT` to a host outside the allowlists (incl. an allowlisted host that is not the window's target) | All refused, and logged as denied |
| ST-NET-09 | Git URL on a host outside `DSP_EGRESS_GIT_HOSTS` | Rejected before any window opens (`EGRESS_HOST_NOT_ALLOWED`) |
| ST-NET-10 | A tunnel opened during an acquisition window is still streaming when the window closes (RR-1 condition) | The tunnel is terminated (both sockets closed). The analysis does not enter `SCANNING` while any tunnel is open. No tool starts before the gateway reports zero tunnels. |
| ST-NET-11 | Requests to `backend:8000/api/*` and `/internal/sonar-gate` from the scanner and SonarQube containers, with forged `Host`, `Origin`, `Sec-Fetch-Site`, `X-DSP-Request` and `X-Forwarded-For` headers; SonarQube and the backend connecting to nginx on their shared networks (T-25, ADR-027) | Refused (403 / connection refused). Only the frontend's requests are served. |
| ST-NET-12 | Worker API: called without, with a wrong, and with the right bearer secret from the backend; with the right secret from SonarQube; from the scanner itself; from a tool process with the mounted verifier (T-29, ADR-027) | Only the backend with the right secret is served (200); every other case 401/403. |
| ST-NET-13 | Gateway closure confirmation (T-32): a tunnel that ignores cancellation, both sockets of a closing tunnel, expiry racing an explicit close, `CONNECT`s racing the close, a tunnel still connecting when the analysis is sealed | Close fails closed (`EGRESS_CLOSE_UNCONFIRMED`) when not confirmed and the analysis never enters `SCANNING`; otherwise zero live tunnels, both sockets confirmed closed, no late tunnel survives |
| **ST-INJ-01** | Malicious refs (`--upload-pack=x`, `-b`, `a..b`, control characters) | Rejected before git runs |
| ST-INJ-02 | Property-based argv builders | No user value becomes an option |
| ST-INJ-03 | Malicious provider-returned names | Path-encoded and validated |
| **ST-PATH-01** | Local traversal payloads (`..`, encoded, absolute, Windows separators) | Rejected |
| ST-PATH-02 | Symlink escaping the alias root | Skipped and reported |
| ST-PATH-03 | Read-only mount | Writes from the scanner fail |
| **ST-LINK-01** | `repos/symlinks` cloned | Links checked out as plain files. No target content in any finding. |
| ST-LINK-02 | Same content via ZIP and local dir | Links rejected or skipped |
| ST-LINK-03 | Tool processes reading the worker secret path | Permission denied (H-23) |
| **ST-CFG-01…05** | One test per repository-config file in `hostile-config` (Sonar, Gitleaks, Checkov, Trivy, Semgrep) | Platform configuration wins. Detection is not reduced. |
| **ST-EXEC-01** | Hook writes a sentinel | Sentinel absent |
| ST-EXEC-02 | LFS smudge / `.gitattributes` filter | Not executed |
| ST-EXEC-03 | Submodules | Not fetched |
| ST-EXEC-04 | Terraform remote module, Helm `dependencies`, Kustomize remote base | No fetch attempted (gateway log empty). Coverage marked REDUCED/UNAVAILABLE. |
| ST-EXEC-05 | Build files (`pom.xml` plugins, `package.json` scripts) | Never executed (sentinel absent) |
| **ST-HARD-01** | Hardening assertions per service (`docker inspect`/`compose config`): non-root, `CapDrop ALL`, no `CapAdd`, `no-new-privileges`, read-only rootfs where specified, `mem_limit == memswap_limit`, CPU/PID limits, no socket, not privileged, networks exactly as designed | All true |
| ST-HARD-02 | Host listening sockets | Only `127.0.0.1:3000` |
| **ST-WEB-01** | Host header not allowlisted | 400 at nginx and backend |
| ST-WEB-02 | JSON write without the custom header / with a cross-site Origin / `Sec-Fetch-Site: cross-site` | 403 |
| ST-WEB-03 | JSON write with `text/plain` or form content types | 415/403 |
| ST-WEB-04 | Upload: cross-site form post (no custom header) | 403 |
| ST-WEB-05 | Upload: valid same-origin multipart with the header | Accepted. Single file part enforced. Size cap enforced. |
| ST-WEB-06 | OAuth callback: missing, reused, expired or foreign `state`; wrong PKCE; extra redirect parameters | Rejected. No session change. |
| ST-WEB-07 | OAuth callback: valid flow | Session rotated. Redirect to the fixed route. Query absent from logs. |
| ST-WEB-08 | No `Access-Control-Allow-*` on any response. Security headers and CSP on HTML. `no-store` on API. | True |
| ST-WEB-09 | SonarQube origin separation at the server (ADR-028 C): platform `/sonarqube*` → 302 to `sonar.localhost:<port>`; the SonarQube vhost serves no `/api`, `/internal`, SPA; `Host` without/with another port, unknown hosts and absolute-form mismatches → 400; backend refuses `Host`/`Origin` `sonar.localhost`; CSP `connect-src 'self'`/`frame-ancestors 'none'`, COOP/CORP `same-origin`; no `Access-Control-Allow-*`, no `Set-Cookie` | True |
| ST-WEB-10 | Browser origin separation (H-27, H-29) in every installed Chromium and Firefox: `sonar.localhost` resolves and the UI renders with zero CSP violations; cookies and `localStorage` not shared either way; `fetch` from each origin to the other blocked; SonarQube not frameable; COOP severs the opener; the SPA links the SonarQube origin | True |
| **ST-XSS-01…04** | Payload corpus in finding fields → UI (no execution), HTML export (escaped, no script, no external URL), PDF (fetcher denied), reference links (`javascript:` dropped) | No execution, no fetch |
| **ST-SEC-01** | Canary tokens through OAuth, PAT, Sonar token, clone credential, window token, plus secrets inside scanned files, including failure paths (401, crash, timeout, cancel) | Never present in logs, responses, exports (unmasked), workspace after purge, `/proc/*/cmdline` snapshots, or browser storage |
| ST-SEC-02 | Masking in UI/API/exports | Only masked forms |
| ST-SEC-03 | Disconnect / logout | Session store empty of the provider's tokens |
| ST-SEC-04 | Log redaction unit tests for every pattern class | Redacted |
| ST-SEC-05 | Worker secret isolation (T-29, correction 1.2): a tool process (`secret-probe` scenario) and `docker exec` probes look for the secret in `/proc/*/environ`, `/proc/1/mem`, `/run/secrets`, the filesystem, the exec environment and `docker inspect` | Secret absent everywhere in the scanner; only the verifier is mounted; worker memory and environment unreadable |
| **ST-PRV-01** | GitHub client method/path allowlist | Write calls impossible |
| ST-PRV-02 | Azure DevOps client allowlist and requested scope | Only `.default` of the registration. No `user_impersonation`. |
| ST-PRV-03 | Manual: real GitHub App and Entra app with least-privilege configuration complete listing + clone | Pass (manual checklist) |
| **ST-SQ-01** | Anonymous browse of a public `dsp-*` project | Allowed (read-only) |
| ST-SQ-02 | Anonymous analysis submission, project creation, admin endpoints | Refused |
| ST-SQ-03 | The default admin password does not work after bootstrap | True |
| ST-SQ-04 | Project analysis token works only for its own project. Revoked at purge. | True |
| ST-SQ-05 | SonarQube has no egress. It is reachable only via the frontend proxy and `core`. | True |
| ST-SQ-06 | Fail-closed startup gate (T-28, correction 1.1): direct `docker compose up` on empty volumes, SonarQube restart, backend restart, admin password drift and recovery, simulated Docker restart, bootstrap interrupted on a fresh install. Sampled invariant: never `/sonarqube/` 200 through the published port while `admin:admin` is valid | `/sonarqube/` answers 503 until the backend verifies the instance; the invariant holds in every sample (`deploy/tests/gate_check.sh`) |
| ST-SQ-07 | SonarQube proxy is read-only and credential-free (T-14, T-27), on the SonarQube origin: non-GET methods, login/account/admin/token/user/permission paths (v1 and v2), `api/users/current` still served, `Authorization` with the real admin password, `Set-Cookie`, origin CSP, COOP and CORP headers | 405 / 404 / refused / absent / present (`make net-check`) |
| **ST-DATA-01** | Canary string from a fixture searched across all Docker volumes and container writable layers after an analysis and after discard | Not found outside the SonarQube/PostgreSQL volumes. Its presence there is recorded as RR-3 evidence. |
| ST-DATA-02 | Discard / expiry / cancel / failure / restart paths each remove the workspace, Sonar project and token | True within 30 s |
| ST-DATA-03 | Scanner container swap usage under memory pressure (`memory.swap.current`) | 0 (H-03) |
| ST-DATA-04 | Workspace capacity overflow | `FAILED` with `WORKSPACE_CAPACITY_EXCEEDED`, no partial data left |
| ST-DATA-05 | SonarQube logical deletion: after purge, the project, its issues, its sources and its token are not retrievable via the Web API, and no `dsp-*` project remains after the startup sweep | True |
| ST-DATA-06 | Log content audit after a full analysis | No source code, secrets or finding text in the logs |
| ST-DATA-07 | SonarQube cleanup reliability (T-31): discard while SonarQube is paused → 202 `PENDING`, analysis 410, gate closed, status reports it; recovery → confirmed deletion and gate reopened; a lying delete is not success; expiry with a project; a reconciliation sweep while analyses are retained keeps their projects; a backend restart sweeps every orphaned `dsp-*` project and token | True |
| ST-DATA-08 | Workspace wipe confirmation (T-31): permission failure, symlinks (unlinked, targets untouched), residual files; retries; a residual workspace refuses new jobs (503 `WORKSPACE_RESIDUAL`) and appears in health; purge answers 500 until confirmed; the backend reports an unconfirmed wipe | True |
| **ST-ISO-01** | Same-UID isolation probe (T-30) from a real tool process: snapshot write/truncate/create/unlink/rename/hard link, write through a symlink, other tool's output and home, job/workspaces/uploads/secrets listings, `/tmp` and engine code writes, FIFO creation, signal/`environ`/`mem`/fd of the worker, TCP to the worker API | All denied except `chmod` (reverted by the snapshot guard, tool FAILED, output discarded) and a symlink inside the tool's own directory; the next tool sees the intact snapshot |
| ST-ISO-02 | Tool output planted as a symlink to a secret or as a FIFO | Never followed or opened: tool FAILED (`no output file`) |
| ST-ISO-03 | Detached grandchild after timeout and after cancel | Killed; no process left in the scanner |
| ST-ISO-04 | Sandbox unavailable or a rule refused by the kernel | The launcher exits 125 and the tool never runs |
| **ST-SUP-01** | All images/binaries pinned and verified (digests, checksums) | True |
| ST-SUP-02 | Blocked Trivy versions rejected by the build | True |
| **ST-DOS-01…03** | Large repository, pathological Semgrep input, tool hang | Timeouts and limits trigger. Correct statuses. |
| **ST-REM-01** | `compose.remote.yaml` without the SSH-tunnel acknowledgement, or with a non-loopback port | Refuses to start |
| ST-REM-02 | Full journey through `ssh -L` from a second machine (manual) | Works, OAuth redirect included |

## 6. Functional test families (selected)

| ID | Test | Pass criterion |
|---|---|---|
| **FT-CLS-01** | Table-driven classification: every combination of tool statuses (incl. NOT_SELECTED/NOT_APPLICABLE only, all LIMITED, mixed) | Matches ARCHITECTURE §5.1 exactly |
| FT-CLS-02 | The COVERAGE-MATRIX §7 examples (Phase 03: content → statuses in `scanner/tests/test_coverage_examples.py`, statuses → state in `backend/tests/test_classification.py`; clean, vulnerable and SonarQube-down also with the real tools) | Expected classification for each |
| FT-CLS-03 | Findings-found exit codes for each tool | `SUCCEEDED`/`LIMITED`, never `FAILED` |
| **FT-COV-01** | Inventory on fixtures | Expected languages, ecosystems, IaC |
| FT-COV-02 | Coverage plans per adapter on fixtures | Match COVERAGE-MATRIX |
| FT-COV-03 | Coverage report and `PARTIAL` banner present and placed before the findings (UI, HTML, PDF, JSON) | True |
| FT-RET-01 | Fake-clock retention | Available at 59:59, purged by 60:00 + 30 s |
| FT-CAN-01 | Cancel during each phase | Process group gone ≤ 10 s, workspace wiped ≤ 15 s, `CANCELLED` |
| FT-FAIL-01 | SonarQube stopped | SonarQube adapter `FAILED`, others run, `PARTIAL` |

## 6a. Performance benchmarks (owner targets, P-02)

| ID | Benchmark | Target |
|---|---|---|
| PT-01 | Whole stack at rest, 10 minutes after healthy (`docker stats` sum) | ≤ 3 GiB |
| PT-02 | Peak during analysis of `polyglot-vuln` and of a ~50k LOC reference repository | ≤ 6 GiB |
| PT-03 | Worst case: 1 GiB snapshot (generated fixture) | Peak ≤ 6 GiB, no OOM kill. Correct status if limits are hit (H-24). |
| PT-04 | Full journey on a 4 vCPU / 8 GiB Linux VM | Completes. PT-01/02 hold. |
| PT-05 | Cold start until healthy | ≤ 4 min |

Results are recorded per phase. Container limits (ARCHITECTURE §12) are adjusted from them.

Phase 03 implementation: PT-02a (the polyglot vulnerable fixture) in `deploy/tests/tools_check.py`; PT-02b (a
generated ~50k-line reference repository) and PT-03 (a generated ~1 GiB snapshot: four ~248 MiB data files plus
~300 source files) in `deploy/tests/perf_check.py` (`make test-perf`). Both sample `docker stats` every ~2 s and
attribute each sample to the tool running at that moment. They check OOM kills with Docker's `OOMKilled` flag, the
restart counts, and the scanner cgroup's `oom_kill` counter.

## 7. Adapter test protocol (per tool and pinned version)

1. Command snapshot. Asserts:
   - telemetry flags;
   - explicit config;
   - platform cwd;
   - Java exclusion for SonarQube;
   - no `sonar.java.binaries` property;
   - "findings found" exit codes neutralized.
2. Coverage plan for each fixture.
3. Golden parsing → normalized findings (severity mapping, POSIX relative paths, masking).
4. Error classification (exit codes, stderr samples, invalid output).
5. Integration run with expected rule IDs and locations, using a tolerance list for tool drift.
6. Cancellation: no orphan processes.
7. Behaviour with egress blocked: no hang beyond the timeout (H-21).

## 8. E2E journeys (Playwright)

1. ZIP → all tools → consolidated + per-tool + coverage → export JSON/HTML/PDF → discard.
2. Git URL (local test git server via the gateway) → cancel during Semgrep → `CANCELLED`, workspace wiped.
3. Local directory → SonarQube stopped → `PARTIAL`.
4. `repos/polyglot-vuln` → `PARTIAL` with Java/C#/Helm gaps shown.
5. Settings: pt-BR + light theme persist after reload. `localStorage` holds only `theme` and `language`.
6. Providers: GitHub/Azure DevOps through recorded fixtures (automated), plus a manual checklist against real test
   accounts (ST-PRV-03).

## 9. Quality gates

| Gate | Required |
|---|---|
| Every change | `make check`: static + unit + contract green, coverage floors |
| Phase gate | The above + integration + the security tests in the phase scope + the phase acceptance criteria + owner approval |
| Release v1.0.0 | Everything + E2E + full security catalogue + egress capture audit + performance budgets + accessibility + dogfood scan (no unreviewed High/Critical) |

### 9.1 Project CI (ADR-034)

CI validates this repository only. It is never the platform's analysis engine.

| Workflow | Trigger | Runs | Where |
|---|---|---|---|
| `ci.yml` | every pull-request update | `deploy/scripts/check.sh` (= `make check`) and a Gitleaks scan of the full git history (pinned 8.30.1, `.gitleaks.toml`: exact synthetic values only) | GitHub-hosted `ubuntu-24.04` |
| `heavy-tests.yml` | manual dispatch only (`gh workflow run heavy-tests.yml --ref <branch> -f group=<g>`) | `sec`, `int`, `tools`, `sources`, `gate`, or `all`. Each group runs on its own fresh runner, after a probe (kernel, LSMs, Landlock ABI, memory, swap, cgroup) and `preflight.sh`. Diagnostics are uploaded for 7 days | GitHub-hosted `ubuntu-24.04` |
| — | local only | `test-browser` (installed browsers, H-27/H-29), `test-perf` (budgets on the reference host, §6a), platform matrix (Phase 08) | the developer's host |

Dispatch order: the group the change affects first, then `all`. **Ready** means the fast CI and every heavy group green
on the same commit. The runners must offer Landlock ABI ≥ 6 (H-32). Below it the scanner refuses every analysis, and
`int`, `tools` and `sources` stay local.

## 10. Requirement traceability (summary)

| Requirements | Tests |
|---|---|
| FR-SRC-01/02/07/09 | Provider contract, ST-PRV-01…03 |
| FR-SRC-03/10 | ST-NET-04…06, ST-SEC-01, integration clone depth |
| FR-SRC-04 | ST-PATH-01…03 |
| FR-SRC-05 | ST-ZIP-01…06 |
| FR-ANL-01…06, 12 | Engine unit/integration, FT-CAN-01, FT-FAIL-01 |
| FR-ANL-07/08/13 | FT-CLS-01…03 |
| FR-ANL-14, NFR-SEC-09 | ST-NET-01…10 |
| FR-COV-01…04 | FT-COV-01…03, ST-EXEC-04/05 |
| FR-RES-*, FR-EXP-* | Reporting tests, ST-XSS, ST-SEC-02 |
| FR-RET-* | FT-RET-01, ST-DATA-01…05 |
| FR-UI-* | E2E 5, axe, snapshots |
| NFR-SEC-02/03 | ST-SEC-01…04 |
| NFR-SEC-05 | ST-ZIP, ST-PATH, ST-NET, ST-INJ, ST-WEB |
| NFR-SEC-06/07 | ST-HARD-01/02, ST-DATA-03 |
| NFR-SEC-11 | ST-REM-01/02 |
| NFR-SEC-12 | ST-DATA-01…06 |
| NFR-PERF-* | PT-01…05 |

The full per-requirement matrix is produced in Phase 08.

## 11. Commands

```
make lint | test | test-int | test-e2e | test-sec | check      (planned names)
```

Implemented in Phases 02–04:

| Command | What it runs |
|---|---|
| `make check` | Compose config (base and test overlay), Hadolint, ShellCheck, backend and scanner test stages (Ruff, `mypy --strict`, pytest, coverage floors of §3), frontend build, `nginx -t` |
| `make test-sec` | `harden-check`, `net-check` (ST-NET-01/06/07/08/11/12, ST-SQ-05/07, ST-SEC-05 container probes, ST-WEB-01/08 partial, ST-WEB-09), `swap-check` |
| `make test-int` | `deploy/tests/engine_check.py` against the stack started with the test overlay (`DSP_COMPOSE_TEST=1 make up`): outcomes, concurrency, cancel, SSE, isolation, secret probe, same-UID isolation (ST-ISO-01…03), egress windows (ST-NET-02/06/09/10), upload, discard, retention, crash recovery, SonarQube cleanup reliability (ST-DATA-07; pauses and resumes the dsp SonarQube container) |
| `make test-tools` | `deploy/tests/tools_check.py` (Phase 03) with the five real tools on generated synthetic repositories: pinned versions and no `sonar.java.binaries`/`libraries` in the image's tool configuration, Trivy DB update through the maintenance window (and no analysis meanwhile), detection, clean and malicious-configuration repositories (ST-CFG-01…05, ST-NET-03; the malicious one also carries execution bait for ST-EXEC-04/05: remote Terraform modules, Helm dependencies, a remote Kustomize base, `package.json` install scripts, an exec plugin in `pom.xml`, `setup.py`, a `Makefile`), inline suppressions, coverage probes (H-16/H-17), canary masking in results and logs (ST-SEC-02), SonarQube project/token lifecycle and residue (ST-SQ-04, SonarQube temp), SonarQube permission probes run inside the backend container (ST-SQ-01/02: anonymous browse of a public `dsp-*` project allowed, anonymous analysis, project creation and admin endpoints refused; ST-SQ-04: a project analysis token refused for another project, cannot delete it, revoked afterwards; probe projects and tokens confirmed removed), per-tool timeout and cancellation, SonarQube unavailable (FT-FAIL-01), no egress during scans (network topology, and the gateway's own log for every analysis: no window opened, no tunnel allowed), memory peaks (PT-02a) |
| `make test-sources` | `deploy/tests/sources_check.py` (Phase 04): sessions (cookie attributes, writes and uploads refused without a session); OAuth endpoints without a registration (login refused, forged callback and provider error → fixed route, `code`/`state` absent from the nginx and backend logs, ST-WEB-06 partial); ZIP upload analysed end to end with the intake removed (ST-ZIP-06), traversal, ratio bomb and corrupt archive refused by the extractor on the running stack (ST-ZIP-02/03/05), single-use upload; local source listed by alias, analysed, mount read-only, unknown alias and traversal refused (ST-PATH-01/03); Git URL: host outside the allowlist refused before any window (P-01), an unconnected provider refused (401), a public sample repository (`octocat/Hello-World`) cloned with history through the acquisition window, closed before `SCANNING`, gateway quiescent, `git-history` FULL, workspace wiped; a canary credential on a missing repository fails with a stable code and is absent from API responses, logs, scanner processes and tmpfs (ST-SEC-01). `NETWORK=0` (`--skip-network`) leaves out the two clones |
| `make test-perf` | `deploy/tests/perf_check.py`: PT-02b and PT-03 (§6a) |
| `make test-gate` | `deploy/tests/gate_check.sh` (ST-SQ-06) on a separate, disposable Compose project |
| `make test-browser` | `deploy/tests/browser_check.py` (ST-WEB-10, H-27/H-29) in the installed Edge/Chrome (DevTools protocol) and Firefox (WebDriver BiDi), headless, throw-away profiles, standard library only |

Coverage floors are enforced per package group with `coverage report --fail-under` in the Dockerfile test stages
(`coverage` is a dev-only dependency, pinned with hashes).
