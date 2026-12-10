# Testing Strategy

> Status: **Phase 06 revision (2026-12-10)**. Test IDs below are referenced by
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
| `backend/egress`, `backend/analyses` (incl. classification), `backend/sessions`, `backend/providers`, `backend/findings`, `backend/reporting`, `scanner/sources` (acquisition: extractor, git, local copy), `scanner/sandbox` | ≥ 90 % (enforced in the Dockerfile test stages) |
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
| **ST-XSS-01…04** | Payload corpus in finding and tool fields → UI (no execution), HTML export (escaped, no script, no external URL), PDF (fetcher denied, no active content), reference links (only `https://` kept; `javascript:` and every other scheme dropped) | No execution, no fetch |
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

Phase 05 implementation of ST-XSS (backend test stage, `make check`). The payload corpus is in
`backend/tests/report_fixtures.py`: markup, attribute breakers, script and style injection, URL schemes, CSS fetches,
template syntax, control and bidi characters. The hostile report of `backend/tests/test_report_xss.py` places it in
finding titles, descriptions, paths, rule IDs and package names, in tool reasons, notes and rule metadata, in the
limitations and in the vulnerability-DB values (FR-RES-07). It adds bare URL words (`http://`, `https://`, `www.`,
`mailto:`) to the limitations, to a tool's reason, notes and metadata, and to every finding description.

- ST-XSS-01 (the UI) is Phase 06.
- ST-XSS-02, `test_report_xss.py`: the corpus rendered in `en` and `pt-BR`, both as the HTML export and as the print
  HTML the PDF is made from, stays escaped text: only allowlisted tags and attributes, no `script`, no event handler,
  no URL in any attribute, no `url(` or `@import` in the stylesheet, template syntax printed as data, the
  vulnerability-DB values escaped. Bare URL words stay element text: no `<a>` element.
  `backend/tests/test_reporting.py`: the HTML is one self-contained file without script, and its CSP meta
  (`default-src 'none'`, no `unsafe-inline`) carries the SHA-256 hash of the one embedded stylesheet.
  `backend/tests/test_report_api.py`: every export is served with `no-store`, `nosniff`, a `sandbox` CSP and
  `Content-Disposition: attachment`.
- ST-XSS-03, `test_report_xss.py`: the hostile report renders to PDF while no socket connection is attempted and the
  deny-all fetcher is never called. The file holds no annotation, no `/URI` target and none of 13 active-content names:
  the actions, triggers and forms of ISO 32000-1 §12.6–12.7 (`URI`, `Launch`, `JavaScript`, `JS`, `SubmitForm`,
  `ImportData`, `GoToR`, `GoToE`, `AA`, `OpenAction`, `XFA`), the embedded file stream type `EmbeddedFile` (§7.11.4)
  and the `RichMedia` annotation (ISO 32000-2), read by the inspector described below. Any resource
  reference (`img`, `link`, `@import`, `@font-face`, a `data:` URL, `object`) aborts the render with WeasyPrint's
  `FatalURLFetchingError` instead of being skipped (ADR-035 item 5). `test_report_api.py`: the production command
  (`choom`, `prlimit`, then `python -P -m app.reporting.pdf_child`), run as the export runs it, fails on an HTTP image
  and on a `file:` stylesheet (the deny-all fetcher's refusal) and on an `@font-face` URL (under `RLIMIT_FSIZE` 0,
  WeasyPrint cannot create the font's temporary directory, which comes before any fetch). A local listener receives
  no connection (it is shown to record one), and the same document without the reference renders.
- ST-XSS-04, `test_reporting.py`: the exports keep only well-formed `https://` references (`javascript:`, `data:`,
  `http:`, `ftp:`, `vbscript:`, mixed-case schemes, leading whitespace, scheme-relative, slash-less and over-long links
  dropped; duplicates kept once) and no SonarQube link (ADR-035 item 3). The print HTML prints no finding reference.
  `test_report_api.py`: the findings API returns exactly each finding's `https://` references, in order and once,
  and the retained results keep theirs. `test_report_xss.py`: the source URL, the corpus URLs and the bare URL words
  are in the PDF's laid-out text, yet no page has a link box and the file holds none of them, nor any finding
  reference, as a PDF string.

The PDF inspector of `test_report_xss.py` (standard library only) reads the whole file, not only its raw bytes.
WeasyPrint packs the catalog, page, annotation and font dictionaries into Flate-compressed object streams, and pydyf
writes any string with a non-ASCII character as hexadecimal UTF-16BE: a search of the raw bytes finds neither a link
nor a URL there. The inspector:

- inflates every Flate stream (object, content, font and cross-reference streams);
- searches the bytes that a Flate stream's `/Length` holds after the end of its zlib data as a part of their own;
- decodes every literal and hexadecimal string (escapes, nested parentheses, UTF-16BE or UTF-8 behind a byte-order
  mark, otherwise PDFDocEncoding read as Latin-1);
- lists as opaque what it cannot read (another filter, Flate data that does not inflate completely, bytes after the
  zlib end). The ST-XSS-03 tests require no opaque part.

Positive controls show that it finds what it looks for: the `/Link` annotation and `/URI` action that the real
WeasyPrint writes for an `<a href>`, packed in an object stream; hand-written PDFs with a script, `#xx`-escaped names,
actions in an object stream, and each of the 13 names; a `/URI` action hidden after the zlib end, also between two
whitespace runs longer than 64 KiB; URLs inside encoded strings (hexadecimal UTF-16BE, spaced hexadecimal, octal and
nested literals, UTF-8, escapes), outside streams and in an object stream; and the hexadecimal UTF-16BE bookmark
title that the real WeasyPrint writes.

Status: implemented; tests as listed. The CI results are in the
[Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).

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

Phase 05 implementation of FT-COV-03 (backend test stage; the UI part is Phase 06):

- JSON, `backend/tests/test_reporting.py`: report v1 serializes the analysis (classification), the notice, the
  limitations, the tool statuses and the coverage before the findings, which come last.
- HTML, `test_reporting.py`: in the HTML export and in the print HTML, the classification banner, the limitations and
  the coverage report precede the first finding.
- PDF, `backend/tests/test_report_xss.py`: the laid-out text, read in page order, puts the classification, then the
  limitations, then the coverage report before the findings.
- `deploy/tests/report_check.py` stage 1: the summary served by the running stack carries the classification, notice,
  limitations, tools and coverage.

The JSON report is validated against the published `shared/schemas/report-v1.schema.json` (FR-EXP-01) by
`backend/tests/schema_validator.py`, in `test_reporting.py` and `test_report_api.py`. It is a small draft 2020-12
validator of exactly the keywords the schema uses, and it fails on any other keyword, instead of a `jsonschema`
dependency (ADR-035 item 9). A drift test fails when the model and the published file differ.

Phase 05 export limits, lifecycle and PDF child (backend test stage, `make check`; ADR-035 items 5, 6 and 8; T-43,
T-44). The tests that start the PDF child need Linux `/proc` and util-linux `choom` and `prlimit`, which the backend
image's Debian base provides to the test stage as to the runtime (VERSIONS.md).

- Limits, `backend/tests/test_report_api.py`. Rate limit: the export route draws only on the production limiter's
  `exports` bucket (20 per minute, burst 10, shared by every format). With the clock held, ten exports are served and
  the next one (PDF, JSON or HTML) answers 429 `RATE_LIMITED` before any export starts (no lease). The bucket refills
  at exactly one token per 3 s (none at 2 s or 2.999 s, one at 3 s). Refused exports and queries take no token, and
  no export takes one from another bucket. At most four exports at a time: a fifth gets 429 `EXPORT_BUSY` and no
  lease. One PDF export at a time, the slot held for the whole export: during the layout of 10,000 findings (before
  the first PDF byte) and after the first chunk, a second PDF export gets 429 `EXPORT_BUSY` and starts no second
  child, while a JSON export is still served. The slot is free again once the client leaves or the stream is closed.
- Lifecycle (FR-EXP-05, T-43), `test_report_api.py`.
  - A purge aborts a JSON or HTML stream in progress, and kills a PDF child during its layout before `purge()`
    returns (410).
  - The export lease can kill the child from its spawn (`on_spawn`), before any input is sent. A discard while
    `PdfJob.start` is still sending the input (the child held at a gate before its entry point, nothing read)
    SIGKILLs the child's process group during the discard, writes nothing more to its stdin and answers 410. The test
    asserts the first signal within 0.5 s of the discard's start and the child dead within 2 s; measured in the dev
    image for this test: 0.03–0.06 ms (11 runs); with a real child and 10,000 findings, 0.02–0.1 ms during review
    (not validated bounds). A purge after `PdfJob.start` has sent the input, before the export resumes, kills the
    child during the purge too. A lease already cancelled at the spawn (the retention expires during the spawn) gives
    the child no input at all (410). `PdfJob.start` with an `on_spawn` that kills sends nothing (`EXPORT_CANCELLED`).
    A start cancelled while it sends the input kills the child's group.
  - A client that leaves before the first PDF byte or after the first chunk, and the server cancelling the body's
    task (Starlette's disconnect listener, ASGI spec 2.3), kill the child at once with SIGKILL (to its process group,
    spied when the stream is closed) and release the lease and the PDF slot. The server-cancelled body is never
    presented as complete.
  - An export does not extend the retention.
  - No file written: an audit hook records every path the API process opens for writing during a JSON, an HTML and a
    PDF export, the PDF child's `/proc` files included. There is none. Positive controls: a real file write and
    `/proc` opens are recorded.
  - Every "no process left" check runs before the test's cleanup, with probes shown to see a live child.
- PDF child (T-44), `test_report_api.py`.
  - The spawn: `asyncio.create_subprocess_exec` receives exactly `/usr/bin/choom -n 1000 -- /usr/bin/prlimit
    --fsize=0 --core=0 --cpu=150 --nofile=256 --as=4294967296 -- python -P -m app.reporting.pdf_child` (`python`:
    the API's own interpreter, `sys.executable`), stdin and stdout piped, stderr to `/dev/null`, the allowlisted
    environment, `cwd=/` and a new session. `subprocess.Popen` receives no `preexec_fn`: no Python code runs
    between fork and exec.
  - As started, read from `/proc` while it renders: the spawned PID is the interpreter (the wrappers `exec` in
    place); OOM score 1000; file size 0, core 0, CPU 150 s, 256 open files and 4 GiB of address space, soft equal to
    hard; its own session and process group; exactly the allowlisted environment (a canary variable of the API
    process is absent).
  - From `exec`: with the child held at a gate in its `sitecustomize`, `/proc` polling sees the programs in exec order
    (any of `choom`, `prlimit`, each once, then Python; all three were seen in each of 11 dev-image runs). Whenever
    `prlimit` is seen, the OOM score is already 1000. The OOM score and the five limits already hold at the first
    observation that shows Python.
  - Confinement before third-party code, in a direct run without the wrappers: `confine()` sets the OOM score and the
    five limits, in order, before any module of WeasyPrint or of the libraries it imports is loaded, before any
    renderer library (fontconfig, Pango, HarfBuzz, cairo, FreeType) is mapped, and before the input is read
    (positive control at the read). `pdf_child.main` confines, then imports the renderer, then reads;
    `pdf_worker.main` only reads, renders and writes.
  - A process confined by `confine()`, or by the wrappers alone, cannot write into a file (`File too large`).
- Fail closed (T-44), `test_report_api.py`.
  - Each of the six confinement steps refused in a direct run: exit 1, nothing read, WeasyPrint never imported. With
    the open-file step refused in the child that the export starts: 500 `EXPORT_FAILED`.
  - `choom` missing: the spawn fails, 500 `EXPORT_FAILED`, no child.
  - `prlimit` exiting 1 or missing (`choom` exits 127): 500 `EXPORT_FAILED`, Python never starts in the child, no
    process is left. This holds with an input that fits in the pipe (the failure shows at the first chunk) and with
    one that does not (it shows while the input is sent: `EXPORT_FAILED`, not `EXPORT_CANCELLED`).
  - A refused fork (`EAGAIN`, as at the container's pids limit), through the real route: a JSON 500
    `{"error": "EXPORT_FAILED"}`, with nothing of the OS error in the body.
  - The PDF slot and the lease are released in every case. With the wrapper or the spawn restored, the next PDF
    export is served.
  - Also: invalid input (`EXPORT_FAILED`), the timeout (`EXPORT_TIMEOUT`), the 256 MiB input cap
    (`EXPORT_TOO_LARGE`), a killed child failing the stream.
- PDF content (FR-EXP-03, ADR-035 item 6), `test_reporting.py`, `en` and `pt-BR`.
  - Finding cap: the print HTML lists at most `PDF_MAX_FINDINGS` findings (10,000; 5 in the tests), the most severe
    first whatever the stored order. One notice before the first finding states how many of how many it lists. At or
    under the cap, every finding is listed and there is no notice. The HTML export lists all of them.
  - Rule appendix: each unique rule description once, at most 300 of them; the rest is announced with its exact
    count. A merged finding's description is listed under all its rules.
  - Description cut: a description over 600 characters is printed as its first 599 characters, trailing whitespace
    stripped, then "…", counted on the raw text and escaped afterwards (no split entity). A description of 600
    characters is printed whole, also when it is 840 UTF-8 bytes or longer once escaped. The HTML export and the JSON
    keep every description whole.
  - Report order: `build_report` orders the findings by severity, path and line, whatever the stored order, in the
    JSON, the HTML and the print HTML.

Not tested in the repository:

- The OOM kill itself at the backend's 512 MiB limit, that is, which process the kernel picks (H-33). PT-06 (§6a)
  only checks that no OOM kill occurs. Local measurements during review, with an ad-hoc harness that is not in the
  repository (not validated bounds): with the child already at OOM score 1000, the API was OOM-killed in 4 of 38 runs
  with about 0.8 to 1.5 MiB free before the spawn, and in none of 74 runs with 2 MiB free or more (T-44, RR-11).
- The CPU, address-space and open-file limits being reached: they are only checked as set. The file-size limit is
  exercised (the write tests, the `@font-face` case).
- The residual risks of code running inside the renderer (T-44, RR-10), measured only during review with injected
  code: the child can lower its own OOM score to 0 and raise the API's to 1000, lower the API's limits through
  `prlimit(2)` (a CPU limit made the kernel SIGKILL the API, PID 1), read the API's `/proc/<pid>/environ`, read and
  truncate files in the shared `/tmp`, and exhaust the pids limit; a grandchild that calls `setsid()` escapes the
  process-group kill.
- A child that asyncio fails to register after starting it (`pidfd_open` or the epoll registration failing; injected
  only during review). It is left waiting on stdin, with no input, until the container restarts (T-43, RR-12).

Status: implemented; tests as listed. The CI results are in the
[Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).

## 6a. Performance benchmarks (owner targets, P-02)

| ID | Benchmark | Target |
|---|---|---|
| PT-01 | Whole stack at rest, 10 minutes after healthy (`docker stats` sum) | ≤ 3 GiB |
| PT-02 | Peak during analysis of `polyglot-vuln` and of a ~50k LOC reference repository | ≤ 6 GiB |
| PT-03 | Worst case: 1 GiB snapshot (generated fixture) | Peak ≤ 6 GiB, no OOM kill. Correct status if limits are hit (H-24). |
| PT-04 | Full journey on a 4 vCPU / 8 GiB Linux VM | Completes. PT-01/02 hold. |
| PT-05 | Cold start until healthy | ≤ 4 min |
| PT-06 | PDF export of a 10,000-finding analysis on the running stack (FR-EXP-03) | ≤ 60 s. No OOM kill in the backend. |

Results are recorded per phase. Container limits (ARCHITECTURE §12) are adjusted from them.

Phase 03 implementation: PT-02a (the polyglot vulnerable fixture) in `deploy/tests/tools_check.py`; PT-02b (a
generated ~50k-line reference repository) and PT-03 (a generated ~1 GiB snapshot: four ~248 MiB data files plus
~300 source files) in `deploy/tests/perf_check.py` (`make test-perf`). Both sample `docker stats` every ~2 s and
attribute each sample to the tool running at that moment. They check OOM kills with Docker's `OOMKilled` flag, the
restart counts, and the scanner cgroup's `oom_kill` counter.

Phase 05 implementation: PT-06 is stage 2 of `deploy/tests/report_check.py` (`make test-int`, heavy group `int`). It
times one PDF export of a synthetic 10,000-finding analysis from the request to the last byte through nginx and
checks the response (a complete PDF, `no-store`, attachment). It then reads the backend cgroup's `memory.peak`
(cumulative since the container started, page cache included, so an upper bound for the export), compares the
`oom_kill` counter of `memory.events` before and after, and checks that no PDF child is left. It fails if the export
takes more than 60 s, if an OOM kill occurred, or if the peak reaches the backend's 512 MiB limit. A passing PT-06
means that no OOM kill occurred, so it does not show which process the kernel picks at the limit (H-33, T-44; §6,
"Not tested in the repository").

Local measurements of the current launch (`choom`, `prlimit`, `pdf_child`), 2026-12-09, on the development
workstation (Docker Desktop on WSL2, Docker VM 4.73 GiB). They are not validated bounds (ADR-035 item 11, H-33):

| Where | PDF time | Memory |
|---|---|---|
| Outside the stack, one CPU (`docker --cpus 1`), dev image, `PdfJob`, 10,000 findings, render only, four runs | 34.6 s (the first run; its cause is not established), 19.9 s, 20.5 s and 23.1 s | child peak RSS 309 MiB, parent 114 MiB |
| Running stack, test overlay, `report_check.py`, 10,000 findings, six runs on the same images (runs 3–6 after a host reboot, in the same restarted backend container; runs 5 and 6 with the stage-5 fix), all checks passed except run 6's memory-peak check | 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s | backend `memory.peak` 461 MiB, 481 MiB, 487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB, no OOM kill |

These `memory.peak` values are cumulative since the container started, page cache included, with up to two
10,000-finding analyses retained. Runs 3–6 ran after a host reboot, in the same restarted backend container, so each
of their peaks covers the earlier ones; all six used the same images, whose backend code equals commit `ab06d52`
except docstrings and comments in `backend/app/reporting/pdf.py`. Locally the margin is gone: run 6's stage-2 reading
showed the cumulative peak at the 512 MiB limit, so the stage-2 check "backend: memory peak below its 512 MiB limit"
failed, and the cgroup's `memory.events` counted 54 limit hits (`max`) and no OOM kill (`oom_kill` 0). That failure is
classified environment (a cumulative counter on a long-lived container; CI and a fresh `make up` start a new one), but
it is evidence for H-33 and ADR-035 item 11 (not gate evidence). Stage 2 does not check the `memory.events` `max` delta
during its export (a possible improvement, not implemented). On the running stack, stage 3 also found no PDF child
left 1.6 s, 2.3 s, 2.3 s, 1.5 s, 1.7 s and 1.5 s after its client left during the layout. In stages 4 and 5 (a discard
and a retention expiry during a PDF export), the export answered 410 and was not delivered complete, no PDF child was
left, and a later export answered 404 after the discard and 404 or 410 after the expiry; in runs 5 and 6 the backend
log showed that the purge found the export in progress.

CI results, not local: commit `ab06d52`, `int` group of heavy-tests runs 48315991609 and 48317876620, on a
GitHub-hosted runner (4 CPUs, 15 GiB; the backend at its own 1 CPU and 512 MiB). PT-06: PDF in 16.6 s in both runs,
`memory.peak` 434 MiB and 435 MiB of 512 MiB (78 and 77 MiB of margin), no OOM kill; stage 3: no PDF child left 1.9 s
and 1.3 s after the client left. On commit `3ee9225` (documentation only; heavy-tests run 48367007105): PT-06 9.6 s,
`memory.peak` 435 MiB, no OOM kill, stage 3 1.3 s, but stage 5 failed: that runner rendered the PDF in about 10 s, so
the export ended before the first retention pass after the expiry and was delivered complete. A test defect (the
harness's timing assumption), fixed in `5be7ff9`. On the gate commit `684d09d` (heavy-tests runs 48383551116, `int`,
and 48385449012, `all`): PT-06 9.8 s and 10.2 s, `memory.peak` 435 MiB of 512 MiB in both, no OOM kill, and stage 5
passed on its first attempt in both. Details in the
[Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §9, §10.15 and its gate addendum; the
reference host is Phase 08 (H-33).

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
| FR-COV-01…04 | FT-COV-01…03, ST-EXEC-04/05. In the exports (Phase 05, FR-COV-02/03): FT-COV-03 as implemented in §6, the coverage rows in the JSON, the HTML and the print HTML (`test_reporting.py`), the summary and per-tool routes (`test_report_api.py`), `report_check.py` stage 1; the UI is Phase 06 |
| FR-RES-01/02 | Adapter contract, `backend/tests/test_findings.py` (fingerprints, conservative dedup) |
| FR-RES-03/04/07/08 | `test_reporting.py` (filters incl. suppression, sorting, paging; tool versions, rule-pack metadata and the vulnerability DB's schema version, date, download time, digest, age and staleness in the HTML and the print HTML, `en` and `pt-BR`), `test_report_api.py` (routes; filtered, sorted and paged results checked against an oracle; `409` before terminal, `410` while purged; the HTML export and the PDF's print HTML served by the routes carry the tool versions and the vulnerability-DB block, the JSON export the same values), `test_report_xss.py` (vulnerability-DB values escaped), `report_check.py` stage 1 |
| FR-RES-05 | ST-SQ-01, ST-SQ-07; the findings API keeps the SonarQube link while the analysis is retained and the exports drop it (`test_report_api.py`, `test_reporting.py`); the link in the UI: Phase 06 |
| FR-RES-06 | ST-SEC-02 (views and exports; `test_reporting.py`: canaries and coverage reasons masked in the JSON, the HTML and the print HTML) |
| FR-EXP-01 | Schema drift test and exports validated against the published schema (`schema_validator.py`, §6), `report_check.py` stage 1 |
| FR-EXP-02 | ST-XSS-02, `report_check.py` stage 1 (`en`, `pt-BR`: one CSP meta, no script, every finding listed) |
| FR-EXP-03 | ST-XSS-03; PDF content (§6, `test_reporting.py`: the finding cap and its notice, the 300-entry rule appendix, the 600-character description cut, the report order); the PDF child's confinement, fail-closed paths and PDF slot (§6, `test_report_api.py`); PT-06 (`report_check.py` stage 2; H-33, T-44). Not tested in the repository: the OOM kill at the backend's memory limit and the CPU, address-space and open-file limits being reached (§6) |
| FR-EXP-04 | FT-COV-03, `test_reporting.py` (coverage, limitations, tool versions, times, the vulnerability DB; each source kind, and the source descriptor without credentials, ST-SEC-01), `test_report_api.py` (the HTML export route) |
| FR-EXP-05 | `test_report_api.py` (§6: no file written, audit hook; a purge aborts streams and kills the PDF child, also during its start; a client that leaves or a stream the server cancels frees it; retention not extended), `report_check.py` stages 2–5 |
| FR-RET-* | FT-RET-01, ST-DATA-01…05 |
| FR-UI-* | E2E 5, axe, snapshots |
| NFR-SEC-02/03 | ST-SEC-01…04 |
| NFR-SEC-05 | ST-ZIP, ST-PATH, ST-NET, ST-INJ, ST-WEB |
| NFR-SEC-06/07 | ST-HARD-01/02, ST-DATA-03; the PDF child's rlimits, checked as set (only the file-size limit is exercised), and its timeout (§6, `test_report_api.py`) |
| NFR-SEC-11 | ST-REM-01/02 |
| NFR-SEC-12 | ST-DATA-01…06 |
| NFR-PERF-* | PT-01…05 |

The full per-requirement matrix is produced in Phase 08.

## 11. Commands

```
make lint | test | test-int | test-e2e | test-sec | check      (planned names)
```

Implemented in Phases 02–05:

| Command | What it runs |
|---|---|
| `make check` | Compose config (base and test overlay), Hadolint, ShellCheck, backend and scanner test stages (Ruff, `mypy --strict`, pytest, coverage floors of §3), frontend build, `nginx -t` |
| `make test-sec` | `harden-check`, `net-check` (ST-NET-01/06/07/08/11/12, ST-SQ-05/07, ST-SEC-05 container probes, ST-WEB-01/08 partial, ST-WEB-09), `swap-check` |
| `make test-int` | `deploy/tests/engine_check.py` against the stack started with the test overlay (`DSP_COMPOSE_TEST=1 make up`): outcomes, concurrency, cancel, SSE, isolation, secret probe, same-UID isolation (ST-ISO-01…03), egress windows (ST-NET-02/06/09/10), upload, discard, retention, crash recovery, SonarQube cleanup reliability (ST-DATA-07; pauses and resumes the dsp SonarQube container). Then `deploy/tests/report_check.py` (Phase 05), each stage on a fresh synthetic analysis of 10,000 findings (`--findings`): result queries, filters, paging and the report schema, JSON and HTML (en, pt-BR) exports with their headers, content and totals (stage 1); a complete PDF with its headers, PDF time, backend `memory.peak` and OOM kills (PT-06), no PDF child left, no new file under the backend or nginx `/tmp` after the stage-2 PDF export (file counts before and after; the JSON and HTML exports are covered in-process by `test_report_api.py`), read-only root filesystems, retention not extended (stage 2, FR-EXP-05); a client leaving during the PDF layout leaves no PDF child within 10 s, after which a JSON export is served (stage 3; a JSON export is served even while the PDF slot is held, so the freed PDF slot is asserted only in-process, by `test_client_gone_before_the_first_byte_kills_the_pdf_child` and `test_one_pdf_export_at_a_time`); a discard (stage 4) and a retention expiry (stage 5, skipped below 5,000 findings) during a PDF export: the transfer is not delivered complete, no PDF child survives, a later export answers 404 (404 or 410 after the expiry). Stage 5 starts the render (render time of stage 2 − 5 s)/2 before the expiry, within 1.5–6 s, and asserts from the backend log that the retention pass found the export in progress; an attempt where the pass (every 5 s) landed outside the layout is repeated, at most three attempts, only when the timing explains it (the render ended first and the analysis was gone within one pass + 2 s of the expiry, or the pass came before the PDF child was seen, found the export in progress and the export was not delivered complete), never counts as a pass, and the last attempt is checked as it is (`5be7ff9`; [Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.15). Stages 4 and 5 do not assert that the interrupted download ended promptly after the purge (the child killed rather than left to finish); `test_report_api.py` covers the kill. The CI heavy group `int` runs it as the step `test-report` |
| `make test-tools` | `deploy/tests/tools_check.py` (Phase 03) with the five real tools on generated synthetic repositories: pinned versions and no `sonar.java.binaries`/`libraries` in the image's tool configuration, Trivy DB update through the maintenance window (and no analysis meanwhile), detection, clean and malicious-configuration repositories (ST-CFG-01…05, ST-NET-03; the malicious one also carries execution bait for ST-EXEC-04/05: remote Terraform modules, Helm dependencies, a remote Kustomize base, `package.json` install scripts, an exec plugin in `pom.xml`, `setup.py`, a `Makefile`), inline suppressions, coverage probes (H-16/H-17), canary masking in results and logs (ST-SEC-02), SonarQube project/token lifecycle and residue (ST-SQ-04, SonarQube temp), SonarQube permission probes run inside the backend container (ST-SQ-01/02: anonymous browse of a public `dsp-*` project allowed, anonymous analysis, project creation and admin endpoints refused; ST-SQ-04: a project analysis token refused for another project, cannot delete it, revoked afterwards; probe projects and tokens confirmed removed), per-tool timeout and cancellation, SonarQube unavailable (FT-FAIL-01), no egress during scans (network topology, and the gateway's own log for every analysis: no window opened, no tunnel allowed), memory peaks (PT-02a) |
| `make test-sources` | `deploy/tests/sources_check.py` (Phase 04): sessions (cookie attributes, writes and uploads refused without a session); OAuth endpoints without a registration (login refused, forged callback and provider error → fixed route, `code`/`state` absent from the nginx and backend logs, ST-WEB-06 partial); ZIP upload analysed end to end with the intake removed (ST-ZIP-06), traversal, ratio bomb and corrupt archive refused by the extractor on the running stack (ST-ZIP-02/03/05), single-use upload; local source listed by alias, analysed, mount read-only, unknown alias and traversal refused (ST-PATH-01/03); Git URL: host outside the allowlist refused before any window (P-01), an unconnected provider refused (401), a public sample repository (`octocat/Hello-World`) cloned with history through the acquisition window, closed before `SCANNING`, gateway quiescent, `git-history` FULL, workspace wiped; a canary credential on a missing repository fails with a stable code and is absent from API responses, logs, scanner processes and tmpfs (ST-SEC-01). `NETWORK=0` (`--skip-network`) leaves out the two clones |
| `make test-perf` | `deploy/tests/perf_check.py`: PT-02b and PT-03 (§6a) |
| `make test-gate` | `deploy/tests/gate_check.sh` (ST-SQ-06) on a separate, disposable Compose project |
| `make test-browser` | `deploy/tests/browser_check.py` (ST-WEB-10, H-27/H-29) in the installed Edge/Chrome (DevTools protocol) and Firefox (WebDriver BiDi), headless, throw-away profiles, standard library only |

Coverage floors are enforced per package group with `coverage report --fail-under` in the Dockerfile test stages
(`coverage` is a dev-only dependency, pinned with hashes).
