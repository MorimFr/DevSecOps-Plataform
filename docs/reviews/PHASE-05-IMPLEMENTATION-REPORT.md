# Phase 05 — Reporting Engine: Implementation Report

> **Context**
> - Date: 2026-12-09. Phase 05 started with the owner's approval at the Phase 04 gate (2026-12-08, the owner's
>   "Phase 05 & 06" brief). Phase 06 has not started.
> - Branch `feat/phase-05-reporting-engine`, draft PR #2 to `main` (not merged). Evidence commit **`ab06d52`**
>   (`ab06d5233b836766ae61da3ec3673f506ce212ec`), the branch head when the gate runs started. This report is not part
>   of that commit. Three commits follow it:
>   - `3ee9225` (pushed; the PR head when this revision was written) adds this report and changes only documentation:
>     the doc-sync and the Debian licences in VERSIONS.md (§13). Its fast CI (run 48367008611) is green. Its heavy
>     `all` run (48367007105) is green except `test-int`, which failed in `report_check.py` stage 5: a test defect
>     (§10.15);
>   - `5be7ff9` (not yet pushed when this revision was written; pushed with the documentation commit below) fixes
>     that stage: `deploy/tests/report_check.py` only (§10.15);
>   - the documentation commit that records this revision follows `5be7ff9` and becomes the PR head once pushed. Its
>     runs have **not run yet**: the fast CI, then the heavy `int` group first, then `all`. Their results will be
>     recorded in PR #2 (pending, §14).
> - Author: AI assistant, for owner review.
> - Scope: the owner's Phase 05 brief (result query API, JSON export with JSON Schema v1, HTML in EN and PT-BR, PDF,
>   export lifecycle, tests, VERSIONS.md, completion gate) and the global constraints.
> - **Addendum, 2026-12-10 (§15).** After this report was written, the PR head's runs came back green on `684d09d`,
>   the owner approved the gate (2026-12-09) and merged PR #2 (2026-12-10). The text below is kept as written on
>   2026-12-09, except one sentence corrected in §10 item 10 (see §15): where it says "pending", "not run yet",
>   "proposed" or "not merged", read §15.

> **How the results were produced**
> - The green gate results so far (§6.1) come from **one commit, `ab06d52`**: the fast CI and the heavy groups on
>   GitHub-hosted runners (ADR-034). The same results are still needed on the PR head (pending, §14). CI runs: fast
>   CI (workflow `ci`) 48315980009; heavy-tests 48315991609 (`int` alone) and 48317876620 (`all`). The heavy runs
>   checked out `ab06d52` itself. The fast CI is a `pull_request` run: both its jobs checked out the merge ref
>   `dca1b63` ("Merge ab06d52… into 0fc49a6"), whose tree equals `ab06d52` because `0fc49a6` (`main`) is an ancestor
>   of `ab06d52`; Gitleaks scanned 24 commits (`ci_fast_full.log`).
> - The runs on `3ee9225` (§6.1, §10.15): fast CI 48367008611 (`pull_request`) and heavy-tests 48367007105 (`all`),
>   which checked out `3ee9225` itself. `3ee9225` changes only documentation, so its product code and harness are
>   those of `ab06d52`. Runner probes: kernel `7.0.0-1018-aws` for `test-int` and `test-gate`, `7.0.0-1020-azure`
>   for the other heavy jobs; Landlock ABI 8 on all; for `test-int` also 4 CPUs, 15 GiB and Docker 28.0.4
>   (`runner.md` of the `diagnostics-int` artifact, in `art_head_int/`). Logs: `ci_head_int_failed.log`,
>   `ci_head_int_full.log`; PASS counts of the other heavy jobs read from their job logs (`gh run view --log`).
> - Heavy-job runners (each heavy job's runner probe, H-32): `ubuntu-24.04` (Ubuntu 24.04.5 LTS), 4 CPUs, 15 GiB of
>   memory (15.33–15.61 GiB visible to Docker), 3 GiB of swap, cgroup v2, Docker 28.0.4, Landlock ABI 8; kernel
>   `7.0.0-1020-azure` for every heavy job except `test-sec` of run 48317876620 (`7.0.0-1018-aws`). The fast CI jobs
>   have no runner probe: their log records only the image, `ubuntu-24.04`.
> - CI counts are `[PASS]` lines per job log, as in Phase 04. They include the 10-line preflight, printed twice (the
>   Preflight step, then again inside the run step), and summary lines such as "all report checks passed". For
>   `int`: 207 = 10 (Preflight step) + 197 (run step) (`ci_int_full.log`, `ci_all_full.log`).
> - Results labelled **local** ran on the workstation and are not gate evidence:
>   - `make check` (`check_r6.log`, 10:44), on the working tree just before the commit batch `c51e1d4`…`ab06d52`
>     (10:44–10:45); that tree's equality with `ab06d52` is not recorded (§10.13);
>   - runs 1–3 of `deploy/tests/report_check.py` on the running stack, whose backend code was later hashed against
>     `ab06d52` (§10.13), with the harness from the working tree (its logs print one check label that the committed
>     harness words differently);
>   - a PDF bench outside the stack (`docker run --network none --cpus 1` on `dsp/backend:dev`, with the working
>     tree bind-mounted; the commands are copied in `bench_cmd.txt`), whose code was not hashed (§10.13);
>   - a backend test-stage build of the content committed as `c51e1d4`, alone;
>   - the backend and scanner test stages rebuilt on a clean `ab06d52` tree, for the test counts and coverage that
>     the CI log does not show (§6.2);
>   - after the draft of this report (11:23–11:42): a fourth `report_check.py` run, `test-browser` and `test-perf`,
>     with the harness from the `ab06d52` tree, on the running stack (backend and scanner images built 2026-12-09 at
>     01:29–01:30 from the working tree, frontend container created 2026-12-08 at 21:22; provenance per image in
>     §10.13; §10.14), and the backend image sizes (`local_seq_ab06d52.log`);
>   - after the stage-5 failure on `3ee9225` (15:20–15:38): `report_check.py` runs 5 and 6 with the stage-5 fix, a
>     forced-miss run of stage 5 and a stage-2 render that reads `memory.events`, on the same running stack, with the
>     harness from the working tree (`local_report_fix.log`, `local_report_fix2.log`, `local_memevents.log`); then
>     `make check` on the working tree just before `5be7ff9` (`check_r9.log`, 15:38) (§10.15).
> - Results labelled **review** were measured during the adversarial review rounds, in ad-hoc harnesses that are not
>   in the repository (code injected into the PDF child, OOM headroom series, kill timings, mutation runs). They are
>   local measurements, not validated bounds. The RR-10, RR-11 and RR-12 figures and the kill timings of §8 are
>   quoted from the round-5 review notes (`r5_reviews.txt`, `r5_summary.txt`).
> - Workstation: Windows 11, Docker Desktop with Engine 29.7.2, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, Docker
>   VM with 4.73 GiB of memory, Landlock ABI 7 (preflight, `local_up.log`).
> - Raw logs: CI logs and diagnostics artifacts (7 days) on GitHub; the CI logs were also saved locally
>   (`ci_fast_full.log`, `ci_int_full.log`, `ci_all_full.log`; for `3ee9225`, the `test-int` job's log and its
>   `diagnostics-int` artifact, `ci_head_int_full.log` and `art_head_int/`). Local and review logs are in the session
>   scratchpad on the workstation, outside the repository and not committed; their file names are given where a
>   figure is quoted.
> - **Fixtures.** The Phase 05 tests use synthetic data only: a hostile corpus and random canaries
>   (`backend/tests/report_fixtures.py`), and on the running stack one fresh synthetic analysis per stage, whose single
>   fake tool (test overlay) reports 10,000 findings. The heavy `sources` group still clones GitHub's public sample
>   repository, as in Phase 04 (that report, §10.2).
> - No real provider account, registration, tenant or credential was created or used.

> **Shared host**
> - Port 3100 for the main stack (`DSP_PUBLIC_PORT=3100`).
> - The host rebooted for a Windows update at 10:12 on 2026-12-09 (`LastBootUpTime` 10:12:38, `boot_time.txt`).
>   Docker Desktop was started again with no setting changed. Only the dsp containers and Docker Desktop's buildx
>   builder (`buildx_buildkit_desktop-linux`, restart policy `unless-stopped`) came back, at 10:18:54; no other
>   project's container did (`container_state.txt`). §10.13 says which local runs came before and after the reboot.
>   The WSL VM's `vm.max_map_count` read 1048576 at 01:29 and 262144 at 11:23, after the reboot, which blocked a
>   local rebuild; the cause is not established (a hypothesis in §10.13).
> - No foreign container was stopped, started or changed by this work. The other projects' containers on the host had
>   been stopped for weeks before Phase 05 (`docker ps -a`, 2026-12-09); after the reboot they were left as they were.
> - No Windows, WSL2 or Docker Desktop setting was changed.

## 1. Executive summary

- **The brief's Phase 05 items are built, API only.** Result queries (summary; findings filtered, sorted and paged;
  per-tool result; the report schema), a versioned JSON export with a published JSON Schema v1, a self-contained,
  scriptless HTML export in English and pt-BR, and a WeasyPrint PDF rendered in a confined child process with a
  deny-all fetcher. Exports are built on request and streamed with `no-store` and `attachment`. They are never written
  to a file and never extend the retention. They are refused during a purge, and aborted (the PDF child killed) when
  a Discard or an expiry lands while they run. The UI is Phase 06.
- **No new container, network, volume, privilege or database.** `compose.yaml`, nginx, `scanner/`, `frontend/` and
  the CI workflows are unchanged; the `shared/dsp_common` package, which the scanner image also carries, gained the
  report contracts and their schema generation (§2.1, §2.2). New backend dependencies: Jinja2 3.1.6 and WeasyPrint
  70.0 with the 11 packages they require (hash-locked), and four Debian packages at exact versions (§4).
- **Commit `ab06d52`: every gate check is green.** Fast CI (run 48315980009, on the merge ref `dca1b63`, tree equal
  to `ab06d52`): `make check` and Gitleaks over the full history ("no leaks found"). Heavy `int` alone (run
  48315991609): 207 PASS, 0 FAIL. Heavy `all` (run 48317876620): `sec` 234 PASS, `int` 207, `tools` 122, `sources`
  70, `gate` 36, each with 0 FAIL (`[PASS]` lines per job log, preflight and summary lines included, as in Phase 04).
- **Commit `3ee9225` (documentation only on top of `ab06d52`): one test defect, fixed in `5be7ff9`; the PR head's runs
  are pending.** Fast CI (run 48367008611) green. Heavy `all` (run 48367007105): `sec` 234 PASS, `tools` 122,
  `sources` 70, `gate` 36, each with 0 FAIL; `int` 204 PASS and 2 FAIL, both in `report_check.py` stage 5 ("Retention
  expiring during a PDF export"). That runner rendered the PDF in about 10 s, so the export ended before the first
  retention pass after the expiry and was delivered complete: the harness assumed a longer render. The product
  behaved as specified (FR-RET-01). `5be7ff9` times stage 5 on the measured render and adds a check that the purge
  found the export in progress (§10.15). The documentation commit that records this follows `5be7ff9` and becomes the
  PR head; its fast CI and heavy runs (`int` first, then `all`) have not run yet.
- **A 10,000-finding PDF within 60 s is measured in CI and locally, not on the reference host.** CI `int` group:
  16.6 s in both `ab06d52` runs and 9.6 s on `3ee9225`, backend `memory.peak` 434, 435 and 435 MiB of 512 MiB, no OOM
  kill. Locally, six runs on the running stack: 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s, `memory.peak` 461,
  481, 487, 496, 501 and 512 MiB, no OOM kill. The margin is 77–78 MiB in CI and gone locally: run 6's stage-2
  reading showed the cumulative peak at the limit, with 54 limit hits (`memory.events` `max`, read at 15:37) and no
  OOM kill (§9, §10.15). Not a validated bound; reference host: Phase 08 (H-33).
- **Defects found by review and fixed** (§10.12):
  - 13 product defects. Among them: a PDF child that kept laying out the report after a Discard; a PDF slot held by
    a client that had left; coverage reasons exported unmasked; non-`https` references in the findings API; and an
    OOM-score setup (`preexec_fn`) whose fork got the API killed at the memory limit.
  - 10 test defects. Among them: a vacuous ST-XSS-03 check, because WeasyPrint hides `/URI` and other markers in
    compressed object streams.
- **Open owner decisions** (§14): ADR-035 (proposed), including item 6 (PDF cap) and item 11 (memory margin); the PDF
  child's residual risks RR-10, RR-11 and RR-12 and their options; the dependencies of ADR-035 item 10 and the
  reliance on util-linux `choom`; the `schema_version` field name against ADR-011; T-45, which is open; the
  VERSIONS.md gaps (unpinned transitive Debian packages, the Pyphen dictionaries' licences; the Debian licences are
  now recorded); the process deviations of §10.13; the one-pass retention grace observed in CI (an expired analysis
  served until the next retention pass, up to about 5 s plus the time the passes spend purging; §10.15): document
  it, or fail closed at the expiry.
- **Local runs after the draft** (not gate evidence; §10.13, §10.14): `test-browser` (26 checks, 13 per browser, all
  passed, 0 FAIL) and `test-perf` (all checks passed; stack peaks 3,066 and 3,844 MiB) ran on images built before
  `ab06d52`, whose backend code was compared with the commit. The backend runtime image's compressed content size grew
  by 30.2 MB (`docker image inspect` `.Size`, containerd image store; 359 MB unpacked now, `main`'s not recorded).

## 2. Implementations

### 2.1 Result query API (brief: result query API; ADR-035 item 2)

- Routes in `backend/app/api/reports.py`, mounted in `backend/app/main.py`:
  - `GET /api/analyses/{id}/summary`: the report snapshot without the findings, plus `retention_seconds_left` and the
    live `sonarqube_url` while the analysis is retained;
  - `GET /api/analyses/{id}/findings`, with these query parameters:
    - `severity`, `kind`, `category` and `tool` take several values; `tool` takes at most 16 valid tool IDs,
      otherwise `422 INVALID_REQUEST`;
    - `suppressed` and `multi_tool` are booleans;
    - `cwe` must match `^CWE-[0-9]{1,6}$`; `path` is a prefix of at most 1,024 characters;
    - `q` is at most 200 characters: a case-insensitive substring of the title, the path and the rule IDs, never a
      regular expression;
    - `sort` by severity, path, tool, kind or title, `order` asc or desc;
    - `offset` 0…1,000,000, `limit` 1…500 (default 100);
  - `GET /api/analyses/{id}/tools/{tool_id}` (`tool_id` matches `^[a-z][a-z0-9-]{1,31}$`; an unknown tool gives
    `404 TOOL_NOT_FOUND`);
  - `GET /api/report-schema/v1` (`application/schema+json`).
- Sorting is deterministic: a stable sort by finding ID first, then by the key, so pages neither overlap nor leave
  gaps.
- Findings pages keep only `https://` references, like the exports (ST-XSS-04; fixed in `c51e1d4`).
- Status codes: `409 ANALYSIS_NOT_FINISHED` before the analysis is terminal, `410` while it is purged or discarded,
  `404` once it is gone, like the existing results endpoint.
- Contracts `ResultSummary`, `FindingPage` and `ToolResult` in `shared/dsp_common/report.py`, with new schema files in
  `shared/schemas/`.
- The query routes are not rate-limited. Only the export route draws on a bucket (§2.6).
- **Access model.** The query and export routes are session-free, side-effect-free `GET`s (ADR-024; RUNBOOK §10):
  no session, no `X-DSP-Request` header, no `Origin`. The guard middleware (`backend/app/core/guards.py`) refuses a
  `Host` outside the allowlist, and a browser read whose `Sec-Fetch-Site` is neither `same-origin` nor `none`. Any
  client that reaches the platform origin with an allowed `Host` can read any retained analysis by its ID. The
  `exports` bucket is one for all clients, and its token is drawn before the analysis lookup
  (`backend/app/api/reports.py`), so any such client can spend it. Both rest on the single-operator trust model
  (RR-5).

### 2.2 JSON export and JSON Schema v1 (ADR-035 items 1, 3 and 9)

- `GET /api/analyses/{id}/export/json`. Model `Report` in `shared/dsp_common/report.py`, with `schema_version: "1"`.
  It is published as `shared/schemas/report-v1.schema.json` (JSON Schema draft 2020-12, `$id`
  `urn:dsp:schema:report:v1`) and served at `GET /api/report-schema/v1`. Every export carries the header
  `X-DSP-Report-Schema: 1`.
- Field order: generator, generation time, analysis, notice, limitations, tools, coverage, inventory, source,
  vulnerability DB, SonarQube, summary and `truncated` come before `findings` (FR-COV-03).
- The schema is generated in serialization mode (`Report.model_json_schema(mode="serialization")`). The contract base
  sets `json_schema_serialization_defaults_required=True` (`789bd18`), so every field an export always writes is
  required. Only the serialization-mode schemas changed: the report and the development-only OpenAPI.
- Drift: `test_reporting.py` checks that the file equals the generated schema, with its `$id` and `$schema`;
  `scanner/tests/test_contracts.py` checks every file in `shared/schemas/`. A breaking change needs
  `schema_version: "2"` and a new file (ADR-035 item 1).
- What an export omits (`backend/app/reporting/build.py`):
  - SonarQube links, because the project and its UI are deleted with the analysis;
  - every reference that is not `https://`;
  - any source field outside a per-kind allowlist. No credential, session or token field exists in the model.
- Titles, descriptions, limitations, tool reasons and notes, and coverage reasons are masked again (coverage reasons
  since `1582480`).
- The report orders the findings itself by severity, path and line, whatever order is stored (`c51e1d4`).
- The body is serialized in a thread (`model_dump_json`, indent 2) and sent in 64 KiB slices.
- Tests validate exports with `backend/tests/schema_validator.py`. It implements exactly the keywords Pydantic emits
  and fails on any other keyword, so no `jsonschema` dependency is added (item 9).

### 2.3 HTML export, English and pt-BR (ADR-035 item 4)

- `GET /api/analyses/{id}/export/html?lang=en|pt-BR` (any other value: `422`). One file, rendered by Jinja2 with
  `autoescape` and `StrictUndefined` (`backend/app/reporting/html.py`, `templates/report.html.j2`).
- No script, `link`, `img` or `style` attribute. The one stylesheet (`templates/report.css` plus generated width
  classes) is embedded. A CSP meta element allows only that stylesheet, by its hash, with no `unsafe-inline`:
  `default-src 'none'; style-src 'sha256-…'; img-src 'none'; font-src 'none'; connect-src 'none'; form-action 'none';
  base-uri 'none'`. A `referrer` meta sets `no-referrer`.
- Findings are `<details>` elements, so the file is readable without JavaScript. References are printed as text,
  never as links.
- Order: classification, limitations, tools, coverage; analysis, source, inventory, vulnerability DB and SonarQube;
  summary; then the findings.
- Vulnerability-DB rows (FR-RES-07; added in `c51e1d4`): schema version, date, download time, digest, age and
  staleness.
- i18n (`backend/app/reporting/i18n.py`): one key set for both languages, enforced by a test. A missing key raises
  `MissingTranslationError` and fails the render.
- The HTML is streamed with `Template.generate()` in chunks of about 64K characters. It is rendered on the event loop,
  chunk by chunk, not in a thread: the route wraps the synchronous generator and yields to the loop between chunks.
- `service.py` also has a `400 UNSUPPORTED_LANGUAGE` check. The route's `422` makes it unreachable.

### 2.4 PDF export (ADR-035 items 5, 6 and 11)

- `GET /api/analyses/{id}/export/pdf?lang=…`. WeasyPrint runs in a child process started per export, never in the
  API process: print HTML on stdin, PDF on stdout (`backend/app/reporting/pdf.py`).
- Launch (`a113d6a`), with no `preexec_fn`, so no Python code runs between `fork` and `exec` in a process with
  threads:

  ```
  /usr/bin/choom -n 1000 -- /usr/bin/prlimit --fsize=0 --core=0 --cpu=150 --nofile=256 --as=4294967296 -- \
      <python> -P -m app.reporting.pdf_child
  ```

  `choom` and `prlimit` (util-linux) set the OOM score and the rlimits on themselves and `exec` the next program, so
  both apply before Python starts in the child. `-P` keeps the working directory `/` off `sys.path`.
- The entry point (`pdf_child.py`) calls `confine()` before it imports the renderer. `confine()` writes
  `/proc/self/oom_score_adj` = 1000 and sets `RLIMIT_FSIZE` 0, `RLIMIT_CORE` 0, 150 s of CPU, 256 open files and
  4 GiB of address space, soft equal to hard. Any failure ends the child before it reads its input (fail closed).
- Spawn: `asyncio.create_subprocess_exec` with stdin and stdout piped, stderr discarded, `cwd` `/`, and its own
  session and process group. The environment is an allowlist: `PATH`, `LANG=C.UTF-8`, `HOME=/nonexistent`,
  `PYTHONDONTWRITEBYTECODE`, `PYTHONNOUSERSITE`, `PYTHONHASHSEED=0`, a `PYTHONPATH` derived from where the platform's
  own modules are imported, and `VIRTUAL_ENV` only if set.
- Renderer (`pdf_worker.py`): `HTML(string=…, base_url=None, url_fetcher=DenyAllFetcher())`. The fetcher has no
  `urllib` handler and raises `FatalURLFetchingError` for every URL, so a resource reference aborts the render
  instead of being skipped. The worker reads at most 256 MiB of input and exits with status 3 above that.
- `PdfJob`:
  - refuses input above 256 MiB (`EXPORT_TOO_LARGE`); an `OSError` at the spawn gives `EXPORT_FAILED`;
  - registers the child's kill on the export lease as soon as the child exists, before any input is sent
    (`on_spawn`); a child already killed by then gets no input (`EXPORT_CANCELLED`);
  - kills and reaps the child when sending fails, and kills it on any other exception, cancellation included;
  - every stop by the platform (`PdfJob.kill`) is a `SIGKILL` to the child's process group; a cancellation during
    the spawn itself is handled by asyncio, which kills and reaps the child (review);
  - waits at most 120 s for the first chunk (`EXPORT_TIMEOUT`); a nonzero exit fails the stream.
- Error mapping: `500` for `EXPORT_FAILED` and `EXPORT_TOO_LARGE`, `503` for `EXPORT_TIMEOUT` and
  `EXPORT_CANCELLED`, and `410 ANALYSIS_DISCARDED` when a purge cancelled the lease.
- Print layout (item 6):
  - one paragraph per finding, with a single text node (`white-space: pre-line`);
  - at most 10,000 findings, the most severe first because the report is pre-sorted, with a banner when cut;
  - a rule appendix of at most 300 entries × 600 characters; a merged finding's description is listed once, under
    all its rules (fixed in `1582480`);
  - no finding references are printed. The HTML and JSON always carry every finding and description in full.
- The print HTML is rendered in a thread. The parent drops its reference once the start has sent it (the memory is
  not scrubbed, RR-4).
- System libraries in the backend image's `base` stage: Pango 1.56.3-1, HarfBuzz subset 10.2.0-1+deb13u1, and
  DejaVu 2.37-8, the only font. No font is ever fetched.
- 10,000 findings in ≤ 60 s is a hard check of `report_check.py` stage 2 (PT-06). Results: §6.1 and §9.

### 2.5 Export lifecycle (ADR-035 item 7)

- **On demand and streamed.** `StreamingResponse` with `Content-Disposition: attachment`, `Cache-Control: no-store`
  and `X-DSP-Report-Schema: 1`. The guard middleware also adds `no-store` to every API response. nginx does not
  buffer the stream: `proxy_buffering off`, `proxy_request_buffering off`, `proxy_read_timeout 300s`, above the 120 s
  PDF timeout (`deploy/nginx/snippets/proxy-backend.conf`, unchanged on this branch).
- **Never persisted.** The code path writes no file, the PDF child has `RLIMIT_FSIZE` 0, and the backend and frontend
  root filesystems are read-only, with `/tmp` as their only tmpfs.
- **Leases.** Each export holds an `ExportLease` (`AnalysisManager.open_export`), which requires a terminal analysis
  that is not purging. `purge()` (Discard or retention expiry) runs in this order:
  1. it sets `purging`;
  2. it cancels every lease;
  3. it drops the findings, the inventory and the token;
  4. it cleans up SonarQube and the scanner.
- **Inside an export.** A cancelled lease stops the stream before its next chunk (`ExportCancelledError`), so the
  transfer is aborted and never presented as complete. The PDF child is killed at once, also when the purge lands
  during the child's start: the kill is registered from the spawn, and a kill registered on a lease that is already
  cancelled runs immediately.
- **Client gone.** During the PDF layout the route probes `request.is_disconnected` every 0.5 s and kills the child
  when the client has left. A stream the server stops after the first bytes kills the child in its `finally`.
- **Status codes.** New exports answer `410` during the purge and `404` after it (RUNBOOK §10.4).
- **Retention.** It is never extended: no export code writes `retention_expires_at`.

### 2.6 Limits (ADR-035 item 8)

| Limit | Value | Beyond it |
|---|---|---|
| Export rate: bucket `exports`, for every client and format, drawn only by the export route | 20 per minute, burst 10 | `429 RATE_LIMITED`, before any export starts |
| Exports at a time | 4, of which 1 PDF (the slot is held from the layout to the end of the transfer) | `429 EXPORT_BUSY` |
| PDF input | 256 MiB of print HTML, refused in the parent; the child also stops reading above it (exit 3, which would answer `500 EXPORT_FAILED`) | `500 EXPORT_TOO_LARGE` |
| PDF layout | 120 s wall clock | `503 EXPORT_TIMEOUT` |
| PDF child | 150 s of CPU, 4 GiB of address space, 256 open files, `RLIMIT_FSIZE` 0, no core dump, `oom_score_adj` 1000 | `500 EXPORT_FAILED` |
| PDF content | 10,000 findings; rule appendix 300 entries × 600 characters | banner in the PDF; the HTML and JSON list everything |
| Queries | page ≤ 500, `q` ≤ 200 characters, ≤ 16 tools, offset ≤ 1,000,000 | `422` |

The backend container's limits are unchanged: `mem_limit` = `memswap_limit` = 512m, 1.0 CPU, 128 pids, `/tmp`
tmpfs 64m.

## 3. Files modified

Phase 05 only. `git diff --stat origin/main...ab06d52`: 46 files, +12,245 / −99. The commit that adds this report
(`3ee9225`) changes only documentation files already listed below, plus the report itself (§13, docs). `5be7ff9`
changes only `deploy/tests/report_check.py` (stage 5, §10.15), and the documentation commit after it only
documentation files listed below.

| Area | Files |
|---|---|
| Reporting (new) | `backend/app/reporting/`: `__init__.py`, `build.py`, `html.py`, `i18n.py`, `pdf.py`, `pdf_child.py`, `pdf_worker.py`, `query.py`, `service.py`, `templates/report.css`, `templates/report.html.j2` |
| Backend wiring | `backend/app/api/reports.py` (new), `backend/app/analyses/manager.py` (`ExportLease`, the purge cancels exports), `backend/app/main.py` (router, `exports` limiter) |
| Backend build | `backend/Dockerfile` (Pango, HarfBuzz and DejaVu at exact versions; the schema file in the test stage; `app/reporting/*` in the 90 % floor), `backend/Dockerfile.dockerignore`, `backend/pyproject.toml` (`jinja2>=3.1.6`, `weasyprint>=70.0`, a mypy override), `backend/requirements.lock` and `backend/requirements-dev.lock` (13 packages added to each, with hashes) |
| Contracts | `shared/dsp_common/report.py` (new), `shared/dsp_common/export_schemas.py`, `shared/dsp_common/contracts.py` (serialization defaults required), `shared/schemas/report-v1.schema.json`, `ResultSummary.schema.json`, `FindingPage.schema.json`, `ToolResult.schema.json` (new) |
| Tests (new) | `backend/tests/test_report_api.py` (41 test functions), `test_reporting.py` (33), `test_report_xss.py` (12), `report_fixtures.py`, `schema_validator.py` |
| Harness | `deploy/tests/report_check.py` (new, stages 1–5), `deploy/scripts/ci-heavy.sh` (step `test-report` in the `int` group), `Makefile` (`test-int` also runs `report_check.py`) |
| Docs | `docs/DECISIONS.md` (ADR-035), `docs/SECURITY.md` (header, §5.4–5.6, §6, §8, §9), `docs/THREAT-MODEL.md` (T-43…T-45, RR-10…RR-12), `docs/TESTING-STRATEGY.md`, `docs/RUNBOOK.md` (§10), `docs/IMPLEMENTATION-PLAN.md` (H-33…H-35), `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `README.md`, `CLAUDE.md`, `VERSIONS.md`, this report |

- Not changed: `deploy/compose*.yaml`, `deploy/nginx/`, `frontend/`, `scanner/`, `.github/workflows/`.
- The branch also carries `866efec`, which records the Phase 04 gate decisions (ADR-030…033 approved, RR-9
  accepted, H-31 not pursued). It accounts for the `docs/COVERAGE-MATRIX.md` change and is not Phase 05 work.

## 4. Versions, dependencies and licensing

| Component | Version | Pin | Licence | Notes |
|---|---|---|---|---|
| jinja2 | 3.1.6 | `backend/requirements.lock` (hashes) | BSD-3-Clause | Named by ADR-011 and ADR-020 (Approved). HTML template, autoescape, `StrictUndefined` |
| weasyprint | 70.0 | hashes | BSD-3-Clause | Named by ADR-011 and ADR-020 (Approved). PDF in a child process, deny-all fetcher |
| markupsafe | 3.0.4 | hashes | BSD-3-Clause | Jinja2 escaping |
| pydyf, tinyhtml5, tinycss2, cssselect2, webencodings | 0.13.0, 2.1.0, 1.5.1, 0.10.1, 0.6.1 | hashes | BSD-3-Clause; MIT; BSD-3-Clause; BSD-3-Clause; BSD-3-Clause | WeasyPrint: PDF writer, HTML parser, CSS parser, CSS selectors, encodings |
| pyphen | 0.19.0 | hashes | GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1 | WeasyPrint hyphenation; see the note below |
| pillow | 13.0.0 | hashes | MIT-CMU | WeasyPrint images (the report has none) |
| fonttools, brotli, zopfli | 4.69.1, 1.2.1, 0.4.3 | hashes | MIT; MIT; Apache-2.0 | Font subsetting and WOFF2 |
| libpango-1.0-0, libpangoft2-1.0-0 | 1.56.3-1 | `ARG PANGO_VERSION` | LGPL-2+ and LGPL-2.1+ | Debian trixie; WeasyPrint text layout |
| libharfbuzz-subset0 | 10.2.0-1+deb13u1 | `ARG HARFBUZZ_VERSION` | MIT | Font subsetting |
| fonts-dejavu-core | 2.37-8 | `ARG DEJAVU_VERSION` | bitstream-vera | The only font in the image |
| libfontconfig1, libfreetype6, libharfbuzz0b | 2.15.0-2.3, 2.13.3+dfsg-1+deb13u2, 10.2.0-1+deb13u1 | not pinned: apt dependencies, versions observed in the image | MIT-style (Keith Packard's permission notice); FTL; MIT | §10.7 |
| util-linux (`choom`, `prlimit`) | 2.41.5-0+deb13u1 | base image digest | GPL-2+ | Essential package of the Debian base, not installed by the Dockerfile |

- **Python packages.** The Dockerfile installs both locks with `pip install --no-deps --require-hashes`. The
  `pyproject.toml` bounds (`>=`) are not used for the install. 13 packages were added to each lock; `cffi` 2.1.1,
  WeasyPrint's binding to Pango, was already in the Phase 04 set. `requirements.lock` has 36 packages and
  `requirements-dev.lock` 50; every entry is `==` pinned and has at least one SHA-256 hash (counted). The locks are
  regenerated with the `uv` 0.13.13 image, pinned by digest (VERSIONS.md).
- **Licences.** VERSIONS.md gives the licences "as declared in the installed packages' metadata". The probe output
  that read them from the image was not saved. Checked independently for this report against PyPI's metadata
  (2026-12-09):
  - weasyprint 70.0: classifier "BSD License"; its `requires_dist` (pydyf, cffi, tinyhtml5, tinycss2, cssselect2,
    Pyphen, Pillow, `fonttools[woff]`) matches the locked set;
  - pyphen 0.19.0: `license_expression` "GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1";
  - fonttools: MIT, and its `woff` extra uses brotli and zopfli.
- **Pyphen note.**
  - VERSIONS.md says the platform uses Pyphen unmodified under the MPL-1.1 or LGPL-2.1 option, with no copyleft
    obligation on the platform's own code. That sentence is the project's reading, not a legal review.
  - Pyphen's description says its bundled hyphenation dictionaries come from LibreOffice and are distributed under
    GPL, LGPL and/or MPL. Individual dictionary files may therefore carry narrower licences than Pyphen's code.
  - `report.css` requests no hyphenation (no `hyphens` property). The dictionaries are installed but, by the CSS
    default `hyphens: manual`, not used. This is an inference and was not tested.
  - No workflow pushes or publishes an image; images are built locally.
- **Debian packages.** The four direct packages are pinned by `ARG` in the `base` stage, from which the test, dev and
  runtime stages derive, so the tests run on the runtime's libraries. Their dependencies come from the live trixie
  archive at build time and are not pinned (no snapshot, no `=version`). VERSIONS.md lists three of them as
  "observed in the image"; others, such as Pango's GLib and fribidi stack, are likely but not recorded. The scanner's
  `git` pin has the same property. "The build fails, rather than drifting, once the archive stops serving a version"
  holds for the four pinned packages only.
- **Debian licences.** The licence column above follows VERSIONS.md, which records them in the commit that adds this
  report (not in `ab06d52`). They were read on 2026-12-09 from each package's `/usr/share/doc/<package>/copyright` in
  the running backend image (`ebdd864c…`). Seven of the eight files are machine-readable (DEP-5): their `Files: *`
  stanza gives the licence of the package's main files, and single files can carry other licences listed in the same
  file. libfontconfig1's file is free-form text with no `Files:` or `License:` field: its licence was read from
  Keith Packard's permission notice in it. The first read was not saved; a second, read-only probe of the same files
  in the same container gave the same licences and versions (`debian_licences_probe.txt`, 12:04). The platform
  uses these packages unmodified, as shared libraries, a font and programs it runs. This is the project's reading,
  not a legal review (§10.7).
- **util-linux.** `pdf.py` starts the child through `/usr/bin/choom` and `/usr/bin/prlimit`. The scanner uses the
  same `prlimit` and checks it at build time (`scanner/Dockerfile`); the backend Dockerfile has no such check.
  Instead, the export fails closed when a wrapper is missing or does not exec (tested), the tests start the real
  wrappers, and RUNBOOK §10 tells the operator to check both paths when every PDF export fails.
- **Approval status.**
  - Jinja2 and WeasyPrint are approved by name: ADR-011 ("Jinja2 HTML, WeasyPrint PDF, versioned JSON") and ADR-020,
    both Approved; ARCHITECTURE §14 lists both as BSD-3.
  - The 11 packages they require, the four Debian packages and the reliance on `choom` are named only in ADR-035
    items 5 and 10, which are Proposed. Their approval rides on the Phase 05 gate, as the Phase 04 MSAL dependencies
    did with ADR-033 item 9.
  - No new development or test dependency: the dev group did not change, and the schema validator is in the
    repository (ADR-035 item 9). A chunked PDF render merged with `pypdf` (ADR-035 consequences) would be a new
    dependency; it was not added.
- No new container, network, privilege or volume.

## 5. Implemented architecture

```
Browser ──GET──► nginx (proxy_buffering off) ──► backend (Uvicorn, 1 worker, uid 10001; 512 MiB, 1 CPU, 128 pids)
                                                   ├─ query routes ──► ReportService ──► in-memory results
                                                   └─ export routes ─► ExportLease ◄── purge(): mark, cancel, drop
                                                        ├─ JSON: model_dump_json (thread) ──► 64 KiB slices
                                                        ├─ HTML: Template.generate() (event loop, chunked)
                                                        └─ PDF: print HTML (thread) ──stdin──► PDF child ──stdout──►
                                                                choom -n 1000 → prlimit … → python -P -m
                                                                app.reporting.pdf_child (own session and group)
Response: StreamingResponse, attachment, no-store, X-DSP-Report-Schema: 1. Nothing is written to a file.
scanner, SonarQube, PostgreSQL: not involved.
```

- No container, service, network, volume, database or privilege was added. `compose.yaml` and nginx are unchanged.
  The stack stays at five containers.
- Where each piece runs:
  - in the backend process: the routes, `ReportService`, the queries, `build_report`, the Jinja2 HTML, the JSON
    serialization and the export leases in the `AnalysisManager`;
  - in threads: the JSON dump and the print-HTML render; on the event loop: the HTML stream;
  - in a short-lived child process per PDF export: WeasyPrint, Pango, HarfBuzz and fontTools.
- The PDF child shares the backend container's cgroup (512 MiB, 1 CPU, 128 pids), uid 10001 and every namespace. It
  cannot raise its limits: the container drops every capability and sets `no-new-privileges`.
- Every stop of the child by the platform (`PdfJob.kill`) is a `SIGKILL` to its process group: purge through the
  lease, client gone, timeout, end of the stream, cancellation. A cancellation during the spawn itself is handled by
  asyncio, which kills and reaps the child (review).
- Data flows: THREAT-MODEL review log, 2026-12-08 (browser → nginx → query and export routes, built from the in-memory
  results, streamed, never stored; backend → PDF child over pipes) and 2026-12-09 (no new data flow). Threats T-43,
  T-44 and T-45. Decisions: ADR-035.
- ARCHITECTURE: §4.1 tree updated, purge step 1 cancels exports (§5.5), §11 lists the API-only endpoints until
  Phase 06, and the §12 backend row notes the PDF child within the same 512 MiB (H-33).

## 6. Tests executed

### 6.1 Runs on commits `ab06d52` and `3ee9225`

| Group | Where | Result |
|---|---|---|
| Fast CI: `make check` and Gitleaks over the full history | GitHub | **Green** (workflow `ci`, run 48315980009, `pull_request`: both jobs on the merge ref `dca1b63`, `ab06d52` merged into its ancestor `0fc49a6`, so the tree equals `ab06d52`; Gitleaks scanned 24 commits). Job "make check (lint, types, unit tests, coverage floors)": success. Job "secret scan (Gitleaks, full history)": success, "no leaks found". `make check` builds with `docker build -q`, so the log shows no test counts (§6.2) |
| `test-int` alone (`engine_check.py`, then `report_check.py` as step `test-report`) | GitHub | **Green** (heavy-tests run 48315991609): 207 PASS, 0 FAIL; all engine checks and all report checks passed. PDF of 10,000 findings in 16.6 s, backend `memory.peak` 434 MiB, no OOM kill; client gone: child killed within 1.9 s |
| `test-sec` (harden, net, swap, measure), in `all` | GitHub | **Green** (run 48317876620): 234 PASS, 0 FAIL; stack at rest TOTAL 1.94 GiB (≤ 3 GiB) |
| `test-int` (engine and report), in `all` | GitHub | **Green**: 207 PASS, 0 FAIL. PDF 16.6 s, `memory.peak` 435 MiB, no OOM kill; client gone: child killed within 1.3 s |
| `test-tools` (five real tools), in `all` | GitHub | **Green**: 122 PASS, 0 FAIL. Memory at rest 1,990 MiB; analysis stack peak 2,655 MiB, SonarQube 1,866 MiB |
| `test-sources`, in `all` | GitHub | **Green**: 70 PASS, 0 FAIL |
| `test-gate` (fresh installation, fail closed), in `all` | GitHub | **Green**: 36 PASS, 0 FAIL |
| `test-browser`, `test-perf` (local by ADR-034) | workstation | Not CI evidence. Run locally after the draft, on images built before `ab06d52` (local runs below; §10.13, §10.14) |

CI runs, all on `ab06d52`: fast CI 48315980009 (merge ref `dca1b63`, same tree); heavy-tests 48315991609 (`int`
alone) and 48317876620 (`all`), which checked out `ab06d52` itself. Every heavy job ran on a GitHub-hosted
`ubuntu-24.04` runner with Landlock ABI 8 and cgroup v2 (its runner probe, H-32; details in the header); the fast CI
jobs have no runner probe. The PASS counts are `[PASS]` lines per job log, preflight (printed twice) and summary lines
included, as in Phase 04 (header).

**Runs on `3ee9225`** (the commit that adds this report; documentation only, so the product code and the harness are
those of `ab06d52`):

| Group | Where | Result |
|---|---|---|
| Fast CI: `make check` and Gitleaks over the full history | GitHub | **Green** (workflow `ci`, run 48367008611, `pull_request`): job "make check (lint, types, unit tests, coverage floors)" success; job "secret scan (Gitleaks, full history)" success |
| `test-int` (engine and report), in `all` | GitHub | **Failed** (heavy-tests run 48367007105, `workflow_dispatch`, group `all`): 204 PASS, 2 FAIL. Every engine check and report stages 1–4 passed: PDF of 10,000 findings in 9.6 s, backend `memory.peak` 435 MiB, no OOM kill; client gone: child killed within 1.3 s. Stage 5 failed two checks: "expiry: the interrupted export is not delivered as a complete PDF" (`{'status': 200, 'body': 381630}`) and "expiry: a later export -> 404 or 410" (`200`). A test defect, fixed in `5be7ff9` (§10.15). Runner: kernel `7.0.0-1018-aws`, 4 CPUs, 15 GiB, Docker 28.0.4, Landlock ABI 8 (`runner.md`) |
| `test-sec`, `test-tools`, `test-sources`, `test-gate`, in `all` | GitHub | **Green** (run 48367007105): `sec` 234, `tools` 122, `sources` 70, `gate` 36 PASS, each with 0 FAIL |
| PR head: the documentation commit after `5be7ff9` | GitHub | **Not run yet.** Planned: the fast CI, then the heavy `int` group first, then `all` (§14) |

**Local runs (not gate evidence).**

| Run | Where | Result |
|---|---|---|
| `make check` on the working tree just before the commit batch `c51e1d4`…`ab06d52` (equality with `ab06d52` not recorded, §10.13) | workstation | 10 checks PASS and the summary line, exit 0 (`check_r6.log`) |
| Backend test stage of the content committed as `c51e1d4`, built alone before the commit | workstation | 606 passed; coverage 94 % in the 90 % group, 91 % overall (`commitA_build.log`) |
| Backend and scanner test stages on a clean `ab06d52` tree, rebuilt with `--no-cache-filter test` | workstation | Backend: Ruff and `mypy --strict` clean, 638 passed, coverage 94 % in the 90 % group and 91 % overall. Scanner: Ruff and `mypy --strict` clean, 432 passed, 95 % in its 90 % group (`engine/sandbox`, `engine/sources`) and 89 % overall (`counts_backend.log`, `counts_scanner.log`) |
| `report_check.py`, 10,000 findings, runs 1–3 | workstation, running stack, test overlay | every check passed in each run (`report_check3.log`, `report_check4.log`, `report_check5.log`) |
| `report_check.py`, run 4, after the draft, harness from the `ab06d52` tree | workstation, the same running stack (images of §10.13), test overlay | every check passed; PDF 22.1 s, backend `memory.peak` 496 MiB of 512 MiB, no OOM kill; client gone: child killed within 1.5 s (`local_report_ab06d52.log`) |
| `report_check.py`, run 5, first version of the stage-5 fix, harness from the working tree (15:20–15:22) | workstation, the same running stack and backend container, test overlay | every check passed; PDF 17.9 s, backend `memory.peak` 501 MiB, no OOM kill; client gone: child killed within 1.7 s; stage 5 on attempt 1, render started 6.0 s before the expiry, the purge found the export in progress, the export answered `410`, a later export `404` (`local_report_fix.log`) |
| Stage 5 alone, lead forced to 25–30 s (a local change, not committed; 15:31–15:34) | workstation, the same stack | Attempts 1 and 2 repeated (analysis gone 0.1 s and 0.2 s after the expiry); attempt 3 failed "the retention pass found the export in progress" (`False`) and "not delivered as a complete PDF" (`200`, 381,551 bytes): a scenario never reached does not pass (`local_report_fix2.log`) |
| `report_check.py`, run 6, the final harness (code of `5be7ff9`) (15:34–15:36) | workstation, the same stack and backend container | every check passed except "backend: memory peak below its 512 MiB limit" (512 MiB; classified environment, §10.15); no OOM kill (`0, 0`); PDF 16.7 s; client gone: child killed within 1.5 s; stage 5 on attempt 1, render started 5.9 s before the expiry, API `404`/`410` by 2.9 s after it, the purge found the export in progress, `410`, a later export `404` (`local_report_fix2.log`) |
| Stage 2 alone, reading `memory.events` before and after (15:37) | workstation, the same stack and backend container | PDF 16.4 s; `max` 54 before and after, `oom_kill` 0; `memory.current` 245 → 220 MiB, `anon` 187 → 164 MiB, `file` 50 MiB; the peak check failed again (512 MiB, cumulative) (`local_memevents.log`) |
| `make check` on the working tree just before `5be7ff9` (15:38; equality with `5be7ff9` not recorded) | workstation | 10 checks PASS and the summary line, exit 0 (`check_r9.log`) |
| `test-browser`, after the draft | workstation, the same running stack | 26 checks, 13 in Edge 158 and 13 in Firefox 162, all passed, 0 FAIL (27 `[PASS]` lines with the summary "all browser checks passed") (H-27, H-29) (`local_browser_ab06d52.log`) |
| `test-perf`, after the draft | workstation, the same running stack | All performance checks passed. PT-02b and PT-03 `PARTIAL` as classified, no OOM kill; stack peaks 3,066 and 3,844 MiB (§9, §10.14; `local_perf_ab06d52.log`) |
| PDF render outside the stack, one CPU (`PdfJob` without `on_spawn`; `docker run --network none --cpus 1` on `dsp/backend:dev`, the working tree bind-mounted, `bench_cmd.txt`; code not hashed; §10.13), four runs | workstation | 34.6 s, 19.9 s, 20.5 s, 23.1 s (`pdfbench_r5.log`, `measure_r5c.log`) |

### 6.2 Static checks and unit tests

`make check` (green in the fast CI, run 48315980009; a local PASS on the working tree just before the commit batch,
`check_r6.log`), its 10 checks:
1. Compose config valid;
2. Hadolint on `backend/Dockerfile`;
3. Hadolint on `scanner/Dockerfile`;
4. Hadolint on `frontend/Dockerfile`;
5. ShellCheck on the deploy scripts;
6. backend: Ruff, `mypy --strict`, pytest: 638 passed;
7. scanner: Ruff, `mypy --strict`, pytest: 432 passed (it includes the drift test for every `shared/schemas` file);
8. frontend: tsc strict and Vite build;
9. nginx configuration (`nginx -t`);
10. `deploy/secrets` git-ignored and untracked (the repository-secrets check).

The CI log has no test counts or coverage figures, because `make check` builds with `docker build -q`. The counts
above and the coverage below come from the backend and scanner test stages rebuilt locally on a clean `ab06d52` tree
(`--no-cache-filter test`; `counts_backend.log`, `counts_scanner.log`); the fast CI ran the same stages, with the same
floors, and passed.

Coverage: backend 94 % in the 90 % group and 91 % overall; scanner 95 % in its 90 % group (`engine/sandbox`,
`engine/sources`) and 89 % overall. Floors: 90 % for egress, analyses, findings, sessions, providers and now
`app/reporting/*`; 80 % overall.

The report test files have 86 test functions (more cases with parametrization) and no `skip`, `skipif`,
`importorskip` or `xfail` marker. The PDF child tests need Linux `/proc` and util-linux `choom` and `prlimit`, which
every backend image stage has (Debian base); in `make check` they run in the backend test stage.

### 6.3 Phase 05 tests by ID

Group: **check** is `make check` (backend and scanner test stages; fast CI). **int** is `make test-int` (heavy group
`int`, step `test-report`). The results per group are in §6.1; this table does not repeat them.

| ID | What | Tests | Group |
|---|---|---|---|
| FR-EXP-01 | The published schema equals the generated one (`$id`, draft 2020-12). Exports of `COMPLETED`, `PARTIAL`, `FAILED` and `CANCELLED` analyses with 60 hostile findings validate. The validator rejects six mutated documents and fails closed on an unsupported keyword. Every always-written field is required. The schema route; the JSON served by the export route validates. File drift for every `shared/schemas` file | `test_reporting.py`, `test_report_api.py` (`test_published_schema_route`, `test_exports_are_consistent_streamed_and_not_cached`), `scanner/tests/test_contracts.py` | check |
| FR-EXP-01 (stack) | Schema served with `$id` `urn:dsp:schema:report:v1`; `X-DSP-Report-Schema: 1`; `schema_version` "1"; 10,000 findings, not truncated. No validation against the schema on the stack (standard library only) | `report_check.py` stage 1 | int |
| ST-XSS-01 | Payload corpus in the UI | — | Phase 06, not run |
| ST-XSS-02 | Hostile corpus in en and pt-BR, screen and print HTML: allowed tags and attributes only, no event handler, no URL in an attribute, no `url(` or `@import`, template syntax kept as data, bare URL words never linked. Self-contained and scriptless; the style hash matches the CSP; export headers (`no-store`, `nosniff`, a `sandbox` CSP, `attachment`) | `test_report_xss.py::test_hostile_text_is_escaped_text`, `test_reporting.py` (`test_html_is_self_contained_and_scriptless`, `test_html_style_hash_matches_the_csp`), `test_report_api.py::test_exports_are_consistent_streamed_and_not_cached` | check |
| ST-XSS-02 (stack) | en and pt-BR: one CSP meta starting `default-src 'none'`, no `<script>`, every finding listed | `report_check.py` stage 1 | int |
| ST-XSS-03 | The hostile report renders to PDF with no socket connection and no fetcher call; no annotation, action, `/URI` or unreadable part (PDF inspector, seven positive controls). Any resource reference (`img`, `link`, `@import`, `@font-face`, a `data:` URL, `object`) aborts the render. The production command (`choom`, `prlimit`, `pdf_child`) fetches nothing, with a local listener as positive control | `test_report_xss.py` (`test_hostile_report_renders_to_pdf_without_any_fetch`, `test_any_resource_reference_aborts_the_pdf`, `test_pdf_inspector_*`), `test_report_api.py::test_pdf_child_entry_point_fetches_nothing` | check |
| ST-XSS-04 | Only `https://` references in the exports, also for unfiltered findings, and in the findings API: `javascript:`, `data:`, `vbscript:`, `http:`, `ftp:`, protocol-relative and mixed-case schemes dropped. URLs printed as text, never as links | `test_reporting.py` (`test_exports_drop_sonarqube_links_and_keep_only_https_references`, `test_exports_keep_only_https_references_of_unfiltered_findings`), `test_report_api.py::test_findings_route_serves_only_https_references`, `test_report_xss.py::test_hostile_urls_are_printed_as_text_never_as_links` | check |
| FT-COV-03 | Classification, limitations and coverage before the findings in the JSON, the HTML, the print HTML and the PDF's laid-out text; completeness stated honestly. On the stack, the summary carries the classification, notice, limitations, tools and coverage. UI: Phase 06 | `test_reporting.py` (`test_classification_limitations_and_coverage_come_before_findings`, `test_html_puts_classification_and_coverage_before_findings`, `test_html_states_completeness_honestly`), `test_report_xss.py::test_pdf_layout_puts_classification_before_findings`; `report_check.py` stage 1 | check, int |
| Consistency | JSON and HTML (pt-BR) of one analysis carry the same ID, classification, total and limitations count, and every JSON title appears in the HTML; the PDF of the same analysis is served (`application/pdf`, `%PDF-`) but its content is not compared. The HTML, the print HTML and the JSON carry the same tool versions, source and vulnerability-DB values (en, pt-BR). One finding order in the JSON, the HTML and the print HTML. Page summaries equal the filtered set. On the stack: summary total = findings total = JSON findings = HTML `<details>` = 10,000 | `test_report_api.py` (`test_exports_are_consistent_streamed_and_not_cached`, `test_html_export_route_carries_versions_source_and_vulnerability_db`), `test_reporting.py` (`test_report_orders_findings_itself_whatever_the_stored_order`, `test_paging_covers_the_filtered_set_without_gap_or_overlap`); `report_check.py` stage 1 | check, int |
| ST-SEC-01/02, FR-RES-06 | Canaries never leave unmasked; coverage reasons masked again in every export; the source descriptor never carries a credential; an environment canary does not reach the PDF child. Checked on the JSON, the HTML and the print HTML | `test_reporting.py` (`test_canaries_never_leave_unmasked`, `test_coverage_reasons_are_masked_again_in_every_export`, `test_source_descriptor_never_carries_a_credential`), `test_report_api.py::test_child_environment_is_an_allowlist` | check |
| No external requests | HTML: no URL in any attribute, no `url(` or `@import`, a CSP meta. PDF: ST-XSS-03. On the stack: the CSP and no-script checks only | as ST-XSS-02 and ST-XSS-03 | check, int |
| FR-EXP-05 (no file) | An audit hook sees no file opened for writing by the API during JSON, HTML and PDF exports (with positive controls). The PDF child cannot write data (`File too large`), with `confine()` and with the wrappers alone. On the stack: file counts under the backend and nginx `/tmp` before and after the PDF export; read-only roots | `test_report_api.py` (`test_exports_write_no_file`, `test_pdf_child_cannot_write_files`); `report_check.py` stage 2 | check, int |
| T-43 (races) | A discarded analysis answers `410` for every export and the summary. A purge aborts a JSON or HTML stream and kills a rendering PDF. A purge or a discard during the child's start kills it at once. A lease cancelled at the spawn gets the child no input. A cancelled start, a client gone (before and after the first byte) and a stream the server cancels kill the child. The retention is not extended. The process probes see a live child (positive control) | `test_report_api.py`: 13 tests, listed in §8 (export lease) | check |
| T-43 (stack) | Client gone during the layout: no child within 10 s, then a JSON export is served. Discard and expiry during a PDF: the transfer is not delivered complete, no child is left, a later export answers `404` (`404` or `410` after the expiry). The interrupted export's `410` is observed, not asserted. Stage 5 (since `5be7ff9`, §10.15) starts the render (render time of stage 2 − 5 s)/2 before the expiry, within 1.5–6 s, and asserts from the backend log that the retention pass found the export in progress ("expiry: the retention pass found the export in progress"). An attempt where the pass landed outside the layout is repeated, at most three attempts, only when the timing explains it (the render ended first and the analysis was gone within one pass + 2 s of the expiry, or the pass came before the PDF child was seen, found the export in progress and the export was not delivered complete); a repeated attempt never counts as a pass, and the last attempt is checked as it is | `report_check.py` stages 3–5 (stage 5 skipped below 5,000 findings) | int |
| T-44 (PDF child) | Exact launch argv, no `preexec_fn`. Score 1000, five rlimits soft = hard, own session and group, exact environment: read from `/proc` and already in force at the first observation of Python. `confine()` before any third-party module and before the renderer import. Fail closed when `choom` is missing, when `prlimit` does not exec (5 and 2,000 findings), when the spawn is refused (a JSON `500`), when `confine()` fails. Timeout, oversize input, killed child | `test_report_api.py` (`test_pdf_child_*`, `test_export_fails_closed_*`, `test_a_refused_spawn_fails_the_export_with_a_json_error`, `test_an_export_fails_when_the_pdf_child_cannot_confine_itself`, `test_pdf_job_failures`, `test_a_killed_child_fails_the_stream`, `test_pdf_worker_main_reads_stdin_and_writes_stdout`) | check |
| ADR-035 item 8 (limits) | Exactly 10 exports, then `429 RATE_LIMITED` for every format with no lease taken; one token per 3 s; only the `exports` bucket drawn. 4 exports at a time. 1 PDF at a time, during the layout and after the first chunk, while a JSON export is still served. An unsupported language is refused | `test_report_api.py` (`test_export_route_rate_limit`, `test_at_most_four_exports_at_a_time`, `test_one_pdf_export_at_a_time`, `test_an_export_in_an_unsupported_language_is_refused`) | check |
| FR-EXP-03 (PDF content) | Rule descriptions once and bounded; a merged finding's description under all its rules; the 600-character cut, with the HTML keeping descriptions whole; the cap and its notice (cap lowered to 5); no notice at or under the cap; the cap keeps the most severe of findings stored out of order | `test_reporting.py` (`test_pdf_source_*`, `test_pdf_cap_keeps_the_most_severe_of_findings_stored_out_of_order`) | check |
| PT-06 | One 10,000-finding PDF through nginx, timed to the last byte, ≤ 60 s; a complete PDF with `application/pdf`, `no-store` and `attachment`; backend `memory.peak` below 512 MiB; `oom_kill` unchanged; no child left; retention not extended | `report_check.py` stage 2 | int |
| FR-RES-03/04 | Summary and per-tool routes. Filters, sorts and pages checked against an oracle; `422` on bad queries with no input echoed; `409` before the analysis is terminal. Filter, sort, tie-break and multi-tool cases. On the stack: pages, a filter, `limit` 501 → `422`, an invalid tool → `422`, the per-tool route | `test_report_api.py` (`test_summary_and_tool_routes`, `test_findings_route_filters_sorts_and_pages`, `test_results_of_an_unfinished_analysis_are_refused`), `test_reporting.py` (seven filter, sort and paging tests); `report_check.py` stage 1 | check, int |
| FR-RES-05 | The summary carries the live `sonarqube_url` and the findings API keeps each finding's SonarQube link (`sources[].url`) while the analysis is retained; every export drops them, and the retained results keep them. On the stack: no SonarQube link in the JSON | `test_report_api.py` (`test_summary_and_tool_routes`, `test_findings_route_filters_sorts_and_pages`), `test_reporting.py::test_exports_drop_sonarqube_links_and_keep_only_https_references`; `report_check.py` stage 1 | check, int |
| FR-RES-08 (API side) | The `suppressed` filter selects exactly the findings suppressed in source, alone and combined with other filters; the summaries count `suppressed_in_source` for the whole set and for the filtered set. The HTML flag line: no explicit test (below) | `test_reporting.py` (`test_filters_and_sorting_count_exactly_on_generated_findings`, `test_each_filter_selects_exactly_the_expected_findings`, `test_paging_covers_the_filtered_set_without_gap_or_overlap`) | check |
| FR-RES-07, FR-EXP-04 | Coverage, limitations, versions and times; run metadata; a fresh vulnerability DB and dashes for unknown values; each source kind; the HTML route carries the versions, source and DB (en, pt-BR); DB values escaped | `test_reporting.py` (`test_report_carries_coverage_limitations_versions_and_times`, `test_html_and_pdf_source_*`), `test_report_api.py::test_html_export_route_carries_versions_source_and_vulnerability_db`, `test_report_xss.py::test_hostile_text_is_escaped_text` | check |
| i18n | The same keys in en and pt-BR, everything rendered | `test_reporting.py::test_translations_have_the_same_keys_and_render_everything` | check |

**Known gaps in the tests.**
- No in-process test compares the summary or findings routes directly with the JSON export.
- No test compares the PDF's content (ID, classification, totals) with the JSON; the consistency test checks only
  that the PDF is served (`application/pdf`, `%PDF-`).
- `report_check.py` stage 1 does not validate the export against the schema on the running stack.
- No test searches the PDF bytes for canaries. The masking checks cover the print HTML the PDF is made from.
- Stages 4 and 5 do not assert the interrupted export's `410`; it is printed as check detail only. Nor do they assert
  that the interrupted download ended promptly after the purge, that is, that the child was killed rather than left
  to finish; the in-process tests of `test_report_api.py` cover the kill (§8).
- The stage-2 file check compares counts, so it cannot see a file created and deleted during the export. The JSON
  and HTML exports are covered in-process only.
- The stage-2 memory check reads `memory.peak`, cumulative since the container started: on a long-lived container it
  can fail for an earlier export (§10.15), and it does not show whether this export made the cgroup hit its limit. A
  check on the `memory.events` `max` delta during the export would; it is not implemented.
- Stage 3 cannot show that the PDF slot is free again; that is asserted in-process only.
- The HTML "suppressed" flag line has no explicit test.
- `test_summary_and_tool_routes` is tagged FR-RES-03 and `test_findings_route_filters_sorts_and_pages` FR-RES-04,
  while REQUIREMENTS.md defines FR-RES-03 as the filters and FR-RES-04 as the per-tool view. The docs group 03/04
  together, so coverage is unaffected; the tags look swapped.
- The PDF banner at the production cap (more than 10,000 findings) is tested only with the cap lowered to 5.
- Not tested in the repository: an OOM kill at the 512 MiB limit and which process the kernel picks (H-33); the CPU,
  address-space and open-file limits being reached (checked only as set); the RR-10 residuals; RR-12.

## 7. Results and coverage

- **Queries on the running stack** (`report_check.py` stage 1: CI `int` group, the two `ab06d52` runs and the
  `3ee9225` run; locally, six runs): a 10,000-finding analysis. The summary counts 10,000 findings. The first page
  holds 500 of 10,000 and the last page the remainder. The severity filter returns no low finding. `limit` 501 and an
  invalid tool answer `422`. The per-tool route answers `200`.
- **Exports on the running stack** (CI, `int` alone, run 48315991609; the times are the same in the `all` run):
  - JSON: 10,000 findings, not truncated, no SonarQube link; 7.6 MiB in 0.5 s;
  - HTML: one CSP meta, no script, 10,000 findings listed; 5.0 MiB in 1.8 s (en) and 1.7 s (pt-BR);
  - PDF: a complete file of 381,561 bytes in 16.6 s.
  - Local, run 3 (`report_check5.log`): JSON 1.3 s, HTML 2.1 s (en) and 2.3 s (pt-BR), PDF of 381,490 bytes in
    22.0 s. Run 4 (`local_report_ab06d52.log`): JSON 0.6 s, HTML 2.9 s and 2.5 s, PDF 22.1 s. Runs 5 and 6
    (`local_report_fix.log`, `local_report_fix2.log`): JSON 1.1 s and 0.6 s, HTML 2.0 s and 1.9 s (en), 2.1 s and
    1.9 s (pt-BR), PDF 17.9 s and 16.7 s.
  - CI on `3ee9225` (run 48367007105, `int`): JSON 0.2 s, HTML 1.1 s (en) and 1.0 s (pt-BR), PDF 9.6 s.
- **Coverage report in the exports.** Every export carries the classification, the notice, the limitations, the
  tool statuses and the coverage before the findings, in the JSON, the HTML and the PDF. A PDF above 10,000 findings
  is incomplete by design and says so. The tool coverage of Phase 03 is unchanged (COVERAGE-MATRIX).
- **Unit coverage** (local figures on a clean `ab06d52` tree; the fast CI enforced the same floors, §6.2): backend
  94 % in the 90 % group, which includes `app/reporting/*`, and 91 % overall; scanner 95 % and 89 %. The content
  committed as `c51e1d4`, built alone: 94 % and 91 % (606 tests).

## 8. Security evidence

Control → code → tests → check on the running stack. Group results: §6.1.

- **Deny-all fetcher (ST-XSS-03, T-44; SECURITY §5.5–5.6).**
  - `pdf_worker.py`: `DenyAllFetcher` has no `urllib` handler and its `fetch()` always raises
    `FatalURLFetchingError`, so the render aborts instead of skipping the resource; `base_url=None`. Under
    `RLIMIT_FSIZE` 0 an `@font-face` rule fails even earlier, when WeasyPrint tries to create its temporary
    directory.
  - Tests: no fetch attempt and no socket connect for the hostile report; an `http:` image, a `file:` stylesheet
    link, an `http:` `@import`, an `http:` `@font-face`, a `data:` CSS background and a `file:` object each abort the
    render; the real production command fetches nothing, while a control document renders and the local listener
    passes its self-check.
- **CSP and self-contained HTML (ST-XSS-02, T-11).**
  - `html.py`: the CSP meta allows only the hash of the one stylesheet, with no `unsafe-inline`. API responses also
    carry `default-src 'none'; frame-ancestors 'none'; sandbox` (SECURITY §6).
  - Stack: en and pt-BR each have exactly one CSP meta starting `default-src 'none'`, no script, and every finding.
- **Escaping (ST-XSS-02, T-11).**
  - Jinja2 `autoescape=True`, `StrictUndefined`. Untrusted values go into element content only. A missing
    translation key fails the render.
  - Caveat, T-45: bidirectional and invisible characters are rendered verbatim inside escaped text: nothing executes
    (ST-XSS-02, whose corpus includes U+202E and U+202C), but the display order is not neutralized. T-45 is open,
    not mitigated in Phase 05, and deferred to the Phase 06/07 review (§10.8).
- **`https`-only references (ST-XSS-04).** `https_links` (`shared/dsp_common/findings.py`) keeps only values starting
  with `https://`, at most 512 characters, deduplicated and capped. It is applied to the exports and to the findings
  API (fixed in `c51e1d4`). Stack: no SonarQube link in the JSON.
- **Masking in exports (ST-SEC-01/02; SECURITY §8).** `build.py` masks titles, descriptions, tool reasons, notes,
  limitations and coverage reasons again (coverage reasons since `1582480`). Canary and source-descriptor tests in
  §6.3.
- **Misleading completeness (T-20).** Every format puts the classification, the notice, the limitations, the tool
  statuses and the coverage before the findings, and states completeness honestly; the report orders the findings
  itself; a PDF above 10,000 findings carries a banner saying how many of how many it lists (ADR-035 item 6).
  Tests: the FT-COV-03 row of §6.3 and `test_pdf_cap_keeps_the_most_severe_of_findings_stored_out_of_order`. Stack:
  `report_check.py` stage 1 (the summary carries the classification, notice, limitations, tools and coverage). The
  banner at the production cap is tested only with the cap lowered to 5.
- **PDF inspector (ST-XSS-03; hardened in `c51e1d4`).**
  - It inflates Flate streams and object streams, searches the bytes after a stream's zlib end, decodes literal,
    hexadecimal and UTF-16BE strings, and lists any stream it cannot read.
  - It checks 13 active-content markers (`/URI`, `/Launch`, `/JavaScript`, `/JS`, `/SubmitForm`, `/GoToR`,
    `/OpenAction`, …).
  - Positive controls: WeasyPrint's own link and bookmark output, and hand-written PDFs. The ST-XSS-03 tests require
    no opaque part.
- **PDF child confinement (T-44; ADR-035 item 5; commit `a113d6a`).**
  - Launch, `confine()`, spawn options and environment allowlist: §2.4.
  - Container: uid 10001, read-only root, `cap_drop: ALL`, `no-new-privileges`, `mem_limit` = `memswap_limit` =
    512m, 128 pids, `/tmp` tmpfs 64m.
  - Tests: the child read from `/proc` while it renders (score 1000, five limits soft = hard, own session and group,
    exact environment); the literal production argv without `preexec_fn`; the limits already in force at the first
    observation of Python; `confine()` before any third-party module or native renderer library, and before the
    renderer import; fail closed when it cannot confine itself; no data written into a file; the environment
    allowlist.
  - Review: as uid 10001 the limits cannot be raised (`setrlimit` `ValueError`, `prlimit` `EPERM`), and
    `choom -n -1` gives `EACCES`.
- **Fail-closed paths (T-44).**
  - An `OSError` at the spawn gives `EXPORT_FAILED` and leaves no child. A send failure kills and reaps the child
    (`EXPORT_FAILED`, or `EXPORT_CANCELLED` if it had been killed). Any other exception, cancellation included, kills
    it.
  - Tests: `choom` missing; `prlimit` `/bin/false` or missing, with 5 and 2,000 findings (the 2,000-finding case
    covers the send path and closes the review's surviving mutation V1); a refused spawn (`EAGAIN`) gives exactly
    the JSON `500 EXPORT_FAILED`; `confine()` failing in the export path; a cancelled start; timeout, oversize input,
    killed child.
  - Documented exception: RR-12.
- **Export lease and kill timing (T-43; ADR-035 item 7).**
  - `ExportLease.add_cancel` runs the callback at once if the lease is already cancelled. `purge()` sets `purging`
    and cancels the leases before it drops the results. The child's kill is registered at its spawn, before any
    input. The route probes for a disconnect every 0.5 s. `_guarded`'s `finally` cancels the lease.
  - Tests, 13 in `test_report_api.py`:
    - `test_export_of_a_discarded_analysis_is_410` (JSON, HTML, PDF and summary while the purge is pending);
    - `test_purge_aborts_a_stream_in_progress` (JSON and HTML), `test_purge_kills_a_pdf_that_is_rendering`;
    - `test_purge_while_the_pdf_child_starts_kills_it`,
      `test_a_discard_during_the_start_kills_the_pdf_child_at_once`;
    - `test_a_lease_cancelled_at_the_spawn_gets_the_pdf_child_no_input` (expiry during the spawn),
      `test_pdf_job_sends_no_input_to_a_child_killed_at_its_spawn`, `test_a_cancelled_start_kills_the_pdf_child`;
    - `test_client_gone_kills_the_pdf_child`, `test_client_gone_before_the_first_byte_kills_the_pdf_child`,
      `test_server_cancelling_the_stream_kills_the_pdf_child`;
    - `test_an_export_does_not_extend_retention` (it also shows that `expire_due` aborts a JSON stream);
    - `test_process_probes_see_a_live_pdf_child`, the positive control of the "no child left" probes.
  - The discard-during-start test asserts a `SIGKILL` to the group within 0.5 s of the discard, death within 2 s, a
    `410` caused by `EXPORT_CANCELLED`, no stdin write after the discard, and nothing left in the group or in
    `/proc`. Its docstring records 11 runs in the dev image: `SIGKILL` after 0.03–0.06 ms, reaped after 3–6 ms
    (local measurements recorded in the docstring, not validated bounds; the test asserts only 0.5 s and 2 s).
  - Review, 10,000 findings, child registered: `SIGKILL` 0.02–0.1 ms after the purge began (raw 0.021–0.105 ms, and
    0.025–0.037 ms with the child held at a gate), `410` after 13–41 ms (raw 12.7–14 ms held, 15–41 ms real child). A
    purge during the spawn itself: kill as soon as the spawn returned, 3.3–6.3 ms at 2,000 findings and 15–37 ms at
    10,000, with no byte written to stdin. The earlier order left the child unregistered for 1.5–2.5 s
    (`r5_reviews.txt`).
  - Stack: no child 1.9 s and 1.3 s after the client left in the two CI `int` runs on `ab06d52`, and 1.3 s on
    `3ee9225`; locally 1.6 s, 2.3 s, 2.3 s, 1.5 s, 1.7 s and 1.5 s (six runs). Discard and expiry during a PDF, in
    the two CI runs on `ab06d52` and in the six local runs: `410` observed, the PDF not delivered complete, no child
    left, a later export `404` (`404` or `410` after the expiry). On `3ee9225` the discard stage passed and the
    expiry stage failed: its render ended before the retention pass, a test defect (§10.15). With the fix, in local
    runs 5 and 6, the backend log showed the purge finding the export in progress.
- **No file written (FR-EXP-05).** Streamed only, `attachment`, `no-store`; nginx `proxy_buffering off`; child
  `RLIMIT_FSIZE` 0. Tests: the audit hook and the child write tests. Stack: `/tmp` file counts, read-only roots,
  retention unchanged. Residual: the child can still create empty files, directories, symlinks and FIFOs (SECURITY
  §5.6).
- **Rate and size limits (ADR-035 items 6 and 8).** §2.6; tests in §6.3. PT-06 is the `int` group's stage 2.
- **Mutation checks (review, round 5).** The test writers' own mutants were killed 14 of 14 in `test_report_api.py`,
  3 of 3 in `test_report_xss.py` and 3 of 3 in `test_reporting.py` (`r5_summary.txt`). The verifier's independent
  mutation V1 then survived every test case of `test_report_api.py` (T9, §10.12); the verifier showed in a copy of
  the file that a 2,000-finding case kills it, and that case was added (T9 fix). No later mutation run on the final
  tests is recorded in the review evidence.
- **Regression of earlier controls and repository hygiene.**
  - Secrets: Gitleaks over the full history in the fast CI (run 48315980009: "no leaks found"); the `make check`
    check "`deploy/secrets` git-ignored and untracked" (§6.2; green in the fast CI, local PASS in `check_r6.log`).
    `.gitleaks.toml` is unchanged on the branch.
  - Earlier controls: hardening, network isolation, swap and measurement checks (`sec`: 234 PASS, 0 FAIL); the fresh
    installation and the SonarQube gate failing closed (`gate`: 36 PASS, 0 FAIL); the runner's Landlock ABI and
    cgroup probe (H-32: Landlock ABI 8 in an unprivileged container and cgroup v2 on every heavy job).
  - Locally, after the draft: `test-browser` (H-27, H-29) passed in Edge and Firefox (§10.14; not gate evidence).
  - No diff in `scanner/`, compose, nginx, `frontend/` or `.github/`; no existing test file changed (§13).
  - Local and review logs and harnesses stay in the session scratchpad, outside the repository; none is committed.
- **Not tested in the repository** (SECURITY §5.6, THREAT-MODEL §5): the OOM kill at the limit and which process the
  kernel picks (H-33); `RLIMIT_CPU`, `RLIMIT_AS` and `RLIMIT_NOFILE` being reached; the `setsid()` escape (RR-10);
  the watcher-registration orphan (RR-12); the other compromised-renderer residuals (RR-10, H-35); the banner at the
  production cap; T-45.

## 9. Resource consumption

| Measurement | Where | Value | Target |
|---|---|---|---|
| PT-06: 10,000-finding PDF through nginx, to the last byte | runner (`int` alone, run 48315991609; `int` in `all`, run 48317876620) | 16.6 s and 16.6 s; a complete PDF; no OOM kill | ≤ 60 s, no OOM kill |
| PT-06 on `3ee9225` (same code as `ab06d52`) | runner (`int` in `all`, run 48367007105; kernel `7.0.0-1018-aws`) | 9.6 s; a complete PDF; no OOM kill; `memory.peak` 435 MiB. That job failed in stage 5 (§10.15) | ≤ 60 s, no OOM kill |
| Backend `memory.peak` at the end of stage 2 | runner (`int`, both runs) | 434 MiB and 435 MiB of 512 MiB | < 512 MiB, no OOM kill |
| Client gone during the layout: no PDF child left after | runner (`int`, both runs; and run 48367007105) | 1.9 s and 1.3 s; 1.3 s | within 10 s |
| JSON and HTML exports, 10,000 findings | runner (`int`, both runs) | JSON 7.6 MiB in 0.5 s; HTML 5.0 MiB in 1.8 s (en) and 1.7 s (pt-BR) | — |
| Stack at rest (PT-01) | runner (`sec`) | TOTAL 1.94 GiB | ≤ 3 GiB |
| Stack with the five real tools | runner (`tools`) | at rest 1,990 MiB; analysis peak 2,655 MiB, of which SonarQube 1,866 MiB (small fixture) | ≤ 6 GiB |
| Backend runtime image, compressed content size (`docker image inspect` `.Size`, Docker Desktop's containerd image store) | workstation (local) | `main` (`0fc49a6`, built in a worktree) 55,669,567 bytes; the running image (§10.13) 85,864,880 bytes: +30.2 MB compressed (`local_seq_ab06d52.log`). Unpacked, the running image uses 359 MB on disk (`docker image ls`); `main`'s unpacked size was not recorded | — |
| PT-06, six runs | workstation (local) | 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s, 16.7 s; one more stage-2 render at 15:37: 16.4 s | ≤ 60 s |
| Backend `memory.peak` at the end of stage 2 | workstation (local) | 461, 481, 487, 496, 501 and 512 MiB of 512 MiB (run 6: the check failed, environment, §10.15); no OOM kill | < 512 MiB, no OOM kill |
| Backend `memory.events` (cumulative since the container started, 10:18:54) | workstation (local, 15:37, before and after a stage-2 render) | `max` 54 before and after, `oom_kill` 0; `memory.current` 245 → 220 MiB (`anon` 187 → 164 MiB, `file` 50 MiB) (`local_memevents.log`) | no OOM kill |
| PDF render outside the stack, one CPU, four runs | workstation (local) | 34.6 s (the first run; its cause is not established), 19.9 s, 20.5 s, 23.1 s; child peak RSS 309 MiB, parent 114 MiB (`pdfbench_r5.log`, `measure_r5c.log`) | — |
| JSON export, 10,000 findings | workstation (local, runs 3 and 4) | 7.6 MiB in 1.3 s and 0.6 s | — |
| HTML export, 10,000 findings | workstation (local, runs 3 and 4) | 5.0 MiB; 2.1 s and 2.9 s (en), 2.3 s and 2.5 s (pt-BR) | — |
| PT-02b, reference ~50k LOC: stack peak (`test-perf`) | workstation (local, §10.14) | 3,066 MiB (backend 200 MiB); `PARTIAL`, SonarQube `LIMITED` by design; no OOM kill. Phase 04: 3,114 MiB | ≤ 6 GiB |
| PT-03, worst case ~1 GiB: stack peak (`test-perf`) | workstation (local, §10.14) | 3,844 MiB (scanner 1,881, SonarQube 1,968, backend 143 MiB); `PARTIAL`, Gitleaks and SonarQube `LIMITED`; no OOM kill. Phase 04: 3,686 MiB | ≤ 6 GiB |
| A child left by RR-12 | review (injected `pidfd_open` `EMFILE`) | 59,384 kB resident, unchanged from 6 s to 56 s; 1 of 128 pids (`r5_reviews.txt`) | — |

- `memory.peak` counts from the container's start and includes the page cache, in CI as locally
  ([cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), `memory.peak`). Locally it was measured with up
  to two 10,000-finding analyses retained. The margin is 78 and 77 MiB in CI on `ab06d52` (434 and 435 MiB) and
  77 MiB on `3ee9225` (435 MiB); each CI job starts a new container.
- Locally the margin is gone. Runs 3 to 6 ran in the same backend container, started after the host reboot
  (10:18:54, `RestartCount` 0), so each value is cumulative over the earlier ones: the stage-2 readings rose from
  487 MiB (run 3) to 496 MiB (run 4), 501 MiB (run 5) and the 512 MiB limit (run 6; that check failed). The cgroup's
  `memory.events`, read at 15:37:25, counted 54 limit hits (`max`: the usage was about to go over `memory.max`, which
  triggers reclaim; cgroup v2, `memory.events`) and no OOM kill (`oom_kill` 0). When the hits happened is not
  recorded. Derived from the readings: the peak was still 501 MiB at run 5's stage 2 (about 15:20), so they came
  after it; the peak had reached the limit by run 6's stage-2 reading (about 15:35), and all 54 came before 15:37:25,
  that is during run 5's stages 3–5, the forced-miss run or any stage of run 6. The stage-2 render at 15:37 added
  none. Between 10:18 and 15:36 the container also served runs 3 and 4, `test-browser` and `test-perf` (11:26–11:42).
- Derived from the code, not measured: there is one active analysis at a time, but a retained analysis does not block
  a new one, and no cap on the number of retained analyses was found. A backend that holds more retained results
  than in these runs has less margin.
- The workstation's Docker VM (4.73 GiB) is below the reference host (4 vCPU / 8 GiB); the CI runner (4 CPUs,
  15 GiB) is above it. The backend's own limits (1.0 CPU, 512 MiB, 128 pids) are the same in both. The reference-host
  measurement is Phase 08 (H-33).
- The stack at rest (PT-01) is measured by the `sec` group (1.94 GiB, green). The backend image grew by the Pango and
  HarfBuzz libraries, one font and the Python packages of §4 (+30.2 MB of compressed content; the unpacked growth was
  not measured, since `main`'s unpacked size was not recorded); the API process does not import the renderer.
- The stack peaks of PT-02b and PT-03 were measured again locally after the draft, on images built before
  `ab06d52` (§10.13, §10.14): 3,066 MiB and 3,844 MiB, against 3,114 MiB and 3,686 MiB in Phase 04, both below the
  6 GiB target. `test-perf` ran after `report_check.py` run 4 (11:23:49) and `test-browser` (11:25:51), at 11:26:30,
  on the same backend container, which was already at 200 MiB at rest when `test-perf` began (times:
  `local_seq_ab06d52.log`; 200 MiB at rest: `local_perf_ab06d52.log`). The CI `tools` peak (2,655 MiB) covers a small
  fixture only.

## 10. Deviations from the plan

1. **Parts deferred to Phase 06.** ST-XSS-01 (the UI); the UI side of FR-RES-03/04 and FR-COV-02/03 and the UI part
   of FT-COV-03 (IMPLEMENTATION-PLAN, TESTING-STRATEGY). No UI exists: results and exports are reachable through the
   API only (ARCHITECTURE §11, RUNBOOK §10).
2. **A 10,000-finding PDF within 60 s is measured in CI and locally, not on the reference host.** CI `int` group
   (4-CPU runner; the backend at its own 1.0 CPU, 512m and 128 pids): 16.6 s in both `ab06d52` runs, 9.6 s on
   `3ee9225`. Running stack locally: 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s. One CPU outside the stack:
   34.6 s, 19.9 s, 20.5 s and 23.1 s. Pending: the reference host in Phase 08 (H-33). Not a validated bound.
3. **The memory margin is small in CI and gone locally.**
   - `memory.peak` 434, 435 and 435 MiB of 512 MiB in CI (77–78 MiB of margin); 461, 481, 487, 496, 501 and 512 MiB
     locally (ADR-035 item 11), with the caveats of §9. Run 6's stage-2 reading showed the cumulative peak at the
     limit; 54 limit hits (read at 15:37), no OOM kill (§10.15).
   - No repository test exercises an OOM kill. The OOM preference for the child is not absolute: in the review the
     API was killed in 4 of 38 runs at about 0.8–1.5 MiB free, with the child already at 1000 (RR-11).
   - The owner must still confirm ADR-035 item 11.
4. **The PDF is bounded by design** (ADR-035 item 6): at most 10,000 findings, most severe first, with a banner; a
   rule appendix of 300 entries × 600 characters; no finding references. It awaits the owner's confirmation. The
   ADR-011 fallback "browser print CSS" is not used.
5. **A field name differs from an Approved ADR.** ADR-011 says "JSON with `schemaVersion`". The implementation and
   the proposed ADR-035 item 1 use `schema_version: "1"`, plus the header `X-DSP-Report-Schema: 1`. ADR-035 item 1
   now states that it revises ADR-011's field name, with its reason (doc-sync in the commit that adds this report).
   It is settled only if the owner approves ADR-035 or notes it explicitly.
6. **"Streamed" has two caveats.** The JSON is serialized whole in memory, then sent in 64 KiB slices. The PDF sends
   no byte until its layout is done (ADR-035 item 7). Nothing is written to a file in either case.
7. **Dependencies and VERSIONS.md.**
   - Jinja2 and WeasyPrint are approved by name (ADR-011, ADR-020). The packages they require, the Debian Pango,
     HarfBuzz and DejaVu packages and the use of util-linux `choom` come with ADR-035 items 5 and 10, still proposed.
   - Python packages: versions, hashes and licences are recorded.
   - Debian packages: pinned by `ARG`. Their licences were missing from VERSIONS.md in `ab06d52`, while the brief
     asks for licences (the Phase 04 report gave git's). VERSIONS.md now has a licence column for them, in the commit
     that adds this report: read on 2026-12-09 from `/usr/share/doc/<package>/copyright` in the image, the `Files: *`
     stanza of the seven machine-readable (DEP-5) files, and for libfontconfig1, whose file is free-form text with no
     `Files:` stanza, the permission notice in it. Pango LGPL-2+ and LGPL-2.1+; HarfBuzz MIT; DejaVu bitstream-vera;
     fontconfig MIT-style (Keith Packard's permission notice); FreeType FTL; util-linux GPL-2+. Single files can carry
     other licences listed in the same copyright file. Probe output: `debian_licences_probe.txt` (§4). This is the
     project's reading, not a legal review.
   - libfontconfig1, libfreetype6 and libharfbuzz0b are only "observed in the image", not pinned; other transitive
     packages are still neither pinned nor recorded. util-linux is fixed by the base image digest.
8. **T-45 (bidirectional-text spoofing in exports) is open** and not mitigated in Phase 05. It is deferred to the
   Phase 06/07 review. Bidirectional and invisible characters are rendered verbatim inside escaped text: nothing
   executes (ST-XSS-02, whose corpus includes U+202E and U+202C), but the display order is not neutralized.
9. **The PDF child's residual risks are presented; the owner's decision is pending.**
   - RR-10, RR-11 and RR-12 (THREAT-MODEL §6). ADR-035 options 2–5 are not applied.
   - "No race with cleanup or Discard" holds except in two residual cases:
     - RR-10 point 5: a `setsid()` grandchild of a compromised child survives the group kill, holding the print
       HTML;
     - RR-12: a child that asyncio fails to register is left, with no input, until the backend restarts (about
       58 MiB and one pid each).
10. **Not tested in the repository:** an OOM kill at the limit; the CPU, address-space and open-file limits being
    reached (only checked as set); the RR-10 residuals; RR-12. The OOM kill, the RR-10 residuals and RR-12 were
    measured only in ad-hoc review harnesses; no measurement of the three limits being reached is recorded.
11. **Additions not in the brief, all in the proposed ADR-035:**
    - item 8: the `exports` rate limit (20 per minute, burst 10), at most 4 exports at once of which 1 PDF, the
      256 MiB PDF input cap and the 120 s timeout;
    - item 3: SonarQube links dropped from the exports;
    - item 9: an in-repository schema validator instead of a `jsonschema` dependency.
12. **Defects found during review and fixed.**
    - **Product:**
      - P1 (`86d7b66`): a purge during the PDF child's start did not stop the child. It laid out the report after a
        Discard or an expiry, with a copy of the results, because the kill was registered only after `start()`
        returned. Fix: `ExportLease.add_cancel` runs the kill at once on a lease already cancelled, and the export
        answers `410`. Its tests failed before the fix (commit message).
      - P2 (`86d7b66`): a client that left during the layout held the only PDF slot until the render or the 120 s
        timeout ended. Fix: `request.is_disconnected` is probed every 0.5 s.
      - P3 (`1582480`): the PDF child had no memory bound of its own and print mode had no cap, so the API could be
        the OOM victim. Fix: `oom_score_adj` 1000 (then set in `preexec_fn`, replaced by P10) and the
        10,000-finding cap with a notice.
      - P4 (`1582480`): the rule appendix credited a merged finding's single description to each of its rules.
        Fix: listed once, under all its rules.
      - P5 (`1582480`): coverage reasons were exported unmasked (FR-RES-06). Fix: masked like every other
        exported text.
      - P6 (`789bd18`): the schema was generated in validation mode, so fields with defaults were optional. Fix:
        serialization mode; every field an export carries is required.
      - P7 (`c51e1d4`): the report kept the stored order, so the PDF cap depended on an order the report did not
        own. Fix: `build_report` sorts by severity, path and line.
      - P8 (`c51e1d4`): the findings API returned non-`https` references, while the exports keep `https` only
        (ST-XSS-04). Fix: `https_links` on page items.
      - P9 (`c51e1d4`): the HTML and the PDF lacked the vulnerability DB's schema version, download time and digest
        (FR-RES-07). Fix: rows added in en and pt-BR.
      - P10 (`a113d6a`): `preexec_fn` ran Python between `fork` and `exec` in a threaded process, and the fork, a
        copy of the API at score 0, got the API OOM-killed in 18 of 18 review runs at about 1 MiB free. Fix: the
        `choom`/`prlimit` wrappers, plus `confine()` in the child.
      - P11 (`a113d6a`): during the start of a 10,000-finding PDF the child stayed unregistered for 1.5–2.5 s. Fix:
        registration at the spawn (`on_spawn`).
      - P12 (`a113d6a`): a refused spawn (`EAGAIN`) escaped as a raw exception. Fix: `500 EXPORT_FAILED`.
      - P13 (`a113d6a`): a cancelled start left the child running. Fix: the child is killed on any exception.
      - Not committed: an intermediate design in which the API wrote the child's OOM score through `/proc`. It was
        rejected (ADR-035, rejected alternatives).
    - **Test:**
      - T1: the client-gone test asserted nothing about the child.
      - T2: the rate-limit and single-PDF caps were untested, although a test was named for them.
      - T3: the findings route test could not detect a broken filter, sort or offset.
      - T4: the FR-EXP-04 and FR-RES-07 content of the HTML and the PDF was untested.
      - T5: the ST-XSS-03 active-content check was vacuous, because WeasyPrint packs `/URI` and other markers into
        Flate object streams. Fixed by the PDF inspector with positive controls.
      - T6: the ST-XSS-04 export filter was never exercised, because the fixtures were pre-filtered.
      - T7: the filter tests were vacuous (`all()` over empty results; no multi-tool or paging test).
      - T8: the appendix's "the rest is announced" assertions were always true; the exact count is now asserted.
      - T9 (round 5): the verifier's mutation V1 survived all 48 test cases (parametrized) of
        `test_report_api.py` at the time, after the test writer's own 14 mutants had all been killed (§8): the
        `EXPORT_FAILED` arm of `PdfJob.start` had been untested since the round-4 tests were removed with the design
        they covered. Fixed by the 2,000-finding case.
      - T10 (round 5): nothing proved that the "no process left" probes can see a live child. Fixed by a positive
        control.
      - Five nits: an overclaiming comment in `test_report_xss.py`; a docstring cross-reference; the
        `spy_group_kills` docstring (it records every `killpg` in the process, the tests' own probes included);
        measured ranges in two docstrings exceeded on reproduction (Python first seen at the 16th observation, not
        the 17th; `SIGKILL` after 0.058 ms, not at most 0.05 ms); and "No process was started" in
        `test_export_fails_closed_when_choom_is_missing` (`Popen` forks, the `exec` fails and the child is reaped).
      - All are fixed in the final tests (§6.3).
    - **Documentation:** 23 confirmed findings (completeness, consistency, accuracy, mechanics). Spot checks show
      them fixed in `ab06d52`. Figures from earlier PDF-child launches are absent from the docs.
    - **Review findings not fixed in code**, presented to the owner and documented:
      - a compromised child can raise the API's OOM score, `prlimit` the API (an `RLIMIT_CPU` limit makes the
        kernel `SIGKILL` PID 1), read its `environ`, read and truncate `/tmp`, and exhaust the pids limit: RR-10;
      - a `setsid()` grandchild escapes the group kill: RR-10 point 5 and T-43;
      - the OOM preference is not absolute: RR-11 and H-33;
      - a failed asyncio child-watcher registration leaves the child alive. Option (a), document it, was taken
        (RR-12); option (b), a best-effort kill, is not implemented.
    - **Examined in review and set aside (not reported as findings).** Both are assumptions that the "no race with
      cleanup or Discard" claim relies on:
      - a response body that is never iterated would leak the lease and the PDF slot. Through nginx this cannot
        happen: there is no upstream keepalive, and Uvicorn's send does not yield before the first chunk is read. It
        assumes nginx is the backend's only HTTP client (a compromised PDF child can reach the API's loopback
        listener, RR-10);
      - with asyncio's `ThreadedChildWatcher`, a thread-start `RuntimeError` would leak a child as in RR-12. That
        watcher is used only when pidfd is unusable; under Docker's default seccomp the dev image uses
        `PidfdChildWatcher`. The pids exhaustion of RR-10 (the API could not start threads) could make this
        reachable if the threaded watcher were ever in use.
13. **Process facts.**
    - Commit timing: `86d7b66`, `1582480`, `789bd18` and `f32b0c2` were committed together on 2026-12-08 at
      21:56; `c51e1d4`, `a113d6a` and `ab06d52` on 2026-12-09 at 10:44–10:45.
    - Tests landed in later commits. `1582480` and `789bd18` contain no test changes; their regression tests
      (`test_pdf_source_lists_at_most_the_cap_most_severe_findings_and_says_so`,
      `test_pdf_source_lists_a_merged_finding_description_under_all_its_rules`,
      `test_coverage_reasons_are_masked_again_in_every_export`,
      `test_schema_requires_every_field_an_export_always_carries`) came in `c51e1d4`, and the confinement and
      single-PDF tests in `a113d6a`. `c51e1d4` states that its route tests come with `a113d6a`. CLAUDE.md workflow
      rule 8 asks for a test that fails before the fix: the tests exist, but in later commits.
    - Documents after code: ADR-035, T-43…T-45, RR-10…RR-12, H-33…H-35, SECURITY §5.6 and the VERSIONS.md entries
      entered the repository only in `ab06d52`, after the code commits that implement them. `39d165c` adds the new
      dependencies, and from `1582480` onward the code cites ADR-035 (`a113d6a` also cites H-33 and RR-10…RR-12)
      before those documents exist in the tree (CLAUDE.md process rules 4 and 7).
    - Commit-by-commit builds: only `ab06d52` has a check of its own tree (the fast CI), and only the content of
      `c51e1d4` was built alone, its backend test stage only (§6.1, local). `make check` passed on the working tree
      just before each commit batch, not on each commit of a batch: `check1.log` at 20:49 (`866efec`, 20:54),
      `check.log` at 21:18 (`32e3410` at 21:19, and `39d165c`, committed at 21:20:10 by an amend that added
      `backend/app/reporting/__init__.py`), `check2.log` at 21:55 (`86d7b66` to `f32b0c2`, 21:56) and
      `check_r6.log` at 10:44 (`c51e1d4` to `ab06d52`, 10:44–10:45). The logs do not show that those working trees
      equal the commits. So `32e3410`, `86d7b66`, `1582480`, `789bd18`, `c51e1d4` and `a113d6a` never passed
      `make check` alone, and `866efec`, `39d165c` and `f32b0c2` only through working trees whose equality with
      them is not recorded. After the fast CI and the `int` run, while the `all` run 48317876620 was still running
      (10:56–11:13), the backend and scanner test stages were rebuilt on a clean `ab06d52` tree to count the tests,
      which the CI log does not show (§6.2); the rebuilds ended at 10:58 and 11:00 (`counts_backend.log`,
      `counts_scanner.log`).
    - Commit messages carry superseded statements, which cannot be changed without a force-push: `39d165c` lists
      ST-XSS-01 among its tests, but ST-XSS-01 is Phase 06 and was not run; `39d165c` ("10,000 findings in 18.5 s
      and 321 MiB at one CPU") and `86d7b66` ("freed the child in 1.7 s") quote figures from earlier PDF-child
      launches; `1582480` says that with `oom_score_adj` 1000 "the OOM killer picks it and the export fails instead
      of the API", which review refuted (P10, RR-11). This report and the docs supersede them; their figures are
      those of the current launch.
    - Local runs 1–3, the bench and the local `make check` used the working tree, not a commit:
      - runs 1–3 ran on the running images, whose backend code is hashed below, with the harness from the working
        tree: their logs print "client gone: the export slots are free again", while the committed
        `report_check.py` says "client gone: a JSON export is served" (as run 4's log does);
      - the bench ran `docker run --rm --network none --cpus 1` on `dsp/backend:dev` (created 2026-12-08 at 21:03),
        with no memory limit, the working tree's `backend/`, `shared/dsp_common` and `shared/schemas` bind-mounted
        and a scratch script that calls `PdfJob.start` without `on_spawn`. `pdfbench_r5.log` and `measure_r5c.log`
        print only the results; the commands are in the session transcript, copied to `bench_cmd.txt`. The code it
        ran was not hashed. Why the first run took 34.6 s and the others 19.9–23.1 s is not established;
      - `make check` (`check_r6.log`, 10:44) ran on the working tree; that tree's equality with `ab06d52` is not
        recorded (see "Commit-by-commit builds" above).
    - Host reboot at 10:12 on 2026-12-09 (`LastBootUpTime` 10:12:38, `boot_time.txt`); the dsp containers started
      again at 10:18:54 with `RestartCount` 0 (`container_state.txt`). Before the reboot: `report_check` run 1
      (`report_check3.log`: stack started 01:29:44, checks 01:30:36–01:32:48), run 2 (`report_check4.log`,
      01:32:59–01:35:44) and bench runs 1 and 2 (01:37). After it: `report_check` run 3 (`report_check5.log` at
      10:20, SonarQube healthy at 10:20:09, retention 60 s), bench runs 3 and 4 (10:22), the `c51e1d4` content build
      (10:23–10:24) and `make check` (`check_r6.log`, 10:44). Runs 3 and 4 therefore both ran in the restarted
      backend container. A first attempt of run 3 (10:15:09) and of bench runs 3 and 4 (10:18) failed before any
      product check, because Docker Desktop was not yet running after the reboot (`[FAIL] platform ready`, then
      "failed to connect to the docker API"; `measure_r5b.log`; environment). They were repeated at 10:20 and 10:22.
    - Local runs after the draft (2026-12-09, 11:23–11:42; `local_seq_ab06d52.log` and the files it names), with the
      harness scripts from the `ab06d52` tree:
      - `up.sh` refused to rebuild the stack: the preflight failed on `vm.max_map_count` = 262144 < 524288
        (`local_up.log`, 11:23). It was 1048576 at 01:29, before the 10:12 reboot (`report_check3.log`, preflight);
        no log between the two records it. `fs.file-max` changed in the same interval, from 9223372036854775807 to
        493217, with the same Docker Engine and WSL kernel. The cause is not established. Hypothesis, not tested:
        one VM runs every WSL2 distribution and these kernel settings apply to all of them, so the earlier 1048576
        may have been set by another WSL distribution started before the reboot, not by Docker Desktop; if so, the
        Phase 01 outcome of H-07 depended on that distribution. The value was not changed: Windows and WSL settings
        are out of scope, and the owner restores it (RUNBOOK §6.2: the check, this hypothesis and the restore)
        before a local rebuild;
      - `report_check.py` run 4, `test-browser` and `test-perf` therefore ran on the stack already running, with the
        images of runs 1–3 (§10.14).
    - Provenance of the running images, per image (`container_state.txt`, `img_backend_hashes.txt`,
      `img_frontend_hashes.txt`):
      - backend (`ebdd864c…`, created 01:30:16) and scanner (`c16892ae…`, 01:30:17): built on 2026-12-09 at
        01:29–01:30 from the working tree, before `ab06d52` was committed; both containers created at 01:30. The
        backend image's code, 61 files under `/opt/dsp/app` and `dsp_common`, was compared by SHA-256 with
        `git show ab06d52`: equal, except `backend/app/reporting/pdf.py`, whose difference is in docstrings and
        comments only (its AST equals the commit's once they are ignored). `scanner/` has no diff on the branch. The
        scanner image also carries `shared/dsp_common`, which changed on the branch and was not hashed in that image;
        the backend image's copy, built from the same tree at the same time, equals `ab06d52`;
      - frontend (nginx and the SPA): the 01:29 `up` did not recreate it ("Up 4 hours" at 01:30, `report_check3.log`).
        The container was created on 2026-12-08 at 21:22. Its image field names the index `sha256:a1c88213…`, which
        no longer resolves; its Compose image label names `sha256:47e7c0fc…`, the `linux/amd64` image of the current
        `dsp/frontend:0.1.0` tag (index `c9e8f298…`, created 2026-12-07). `frontend/` and `deploy/nginx` have no diff
        on the branch. In the running container, `nginx.conf`, both snippets and the entrypoint equal `ab06d52`
        (SHA-256, 12:06); the built SPA was not compared;
      - SonarQube and PostgreSQL: upstream images pinned by digest, containers created on 2026-12-08 at 21:22.
      The local stack results therefore come from backend code that equals `ab06d52` except for comments, and from
      nginx files that equal it, not from images built from the commit. `local_seq_ab06d52.log` labels the running
      backend image "ab06d52": it is the image above, built before the commit.
    - CI: fast CI run 48315980009 (on the merge ref `dca1b63`, tree equal to `ab06d52`) and heavy-tests runs
      48315991609 (`int`) and 48317876620 (`all`), on `ab06d52` itself. Then, on `3ee9225`: fast CI run
      48367008611 and heavy-tests run 48367007105 (`all`; `test-int` failed, §10.15).
    - Local runs after the stage-5 failure on `3ee9225` (2026-12-09, 15:20–15:38; §10.15), all with the harness from
      the working tree, on the same running stack (the images above; the backend container started at 10:18:54,
      `RestartCount` 0): `report_check.py` run 5 (15:20–15:22, the first version of the fix), a forced-miss run of
      stage 5 (15:31–15:34), run 6 (15:34–15:36, the final harness, committed at 15:38:45 and amended before the push
      as `5be7ff9` to correct its docstring, one comment and its message, with the code unchanged (AST-equal); the
      harness that ran was not hashed against the commit) and a stage-2 render that reads `memory.events` (15:37). Then
      `make check` passed on the working tree at 15:38:34 (`check_r9.log`); that tree's equality with `5be7ff9` is
      not recorded. The `memory.peak` of runs 3–6 is cumulative over all of them (§9).
14. **`test-browser` and `test-perf` ran locally after the draft, not on images built from `ab06d52`.** ADR-034 keeps
    both local, and Phase 04 ran both.
    - They ran on 2026-12-09 at 11:25–11:42, with the harness from the `ab06d52` tree, on the running stack: backend
      and scanner images built at 01:29–01:30 from the working tree, the frontend container from 2026-12-08 at 21:22
      (provenance per image in §10.13; `up.sh` could not rebuild it). Local results, not gate evidence.
    - `test-browser` (`local_browser_ab06d52.log`): 26 checks, 13 in Edge 158 and 13 in Firefox 162, all passed,
      0 FAIL (27 `[PASS]` lines with the summary line) (H-27, H-29). This group exercises the frontend, nginx,
      SonarQube and the backend (`/api/status`, `/api/config`, the SonarQube gate, the platform API's `404` on the
      SonarQube origin). `frontend/` and `deploy/nginx` have no diff on the branch and the running nginx files equal
      `ab06d52`; the backend did change, and its image's code equals `ab06d52` except comments in `pdf.py` (§10.13).
    - `test-perf` (`local_perf_ab06d52.log`): all performance checks passed.
      - PT-02b (~50k LOC): `PARTIAL`, SonarQube `LIMITED` by design; stack peak 3,066 MiB, backend 200 MiB; no OOM
        kill.
      - PT-03 (~1 GiB): `PARTIAL`, Gitleaks and SonarQube `LIMITED`; stack peak 3,844 MiB (scanner 1,881 MiB,
        SonarQube 1,968 MiB, backend 143 MiB); no OOM kill.
      - Phase 04: 3,114 and 3,686 MiB. Both runs stay below the 6 GiB target, on the workstation's 4.73 GiB VM.
    - The backend runtime image's compressed content size (`docker image inspect` `.Size`, Docker Desktop's
      containerd image store) grew from 55,669,567 bytes (`main`, `0fc49a6`, built in a worktree) to 85,864,880 bytes
      (the running image): +30.2 MB (`local_seq_ab06d52.log`). Unpacked, the running image uses 359 MB on disk
      (`docker image ls`); `main`'s unpacked size was not recorded, so the unpacked growth is not known.
    - Not measured: these runs on images rebuilt from `ab06d52` or from the PR head, and on the reference host
      (Phase 08).
15. **`report_check.py` stage 5 failed on `3ee9225`: a test defect, fixed in `5be7ff9`.**
    - **What failed.** Heavy-tests run 48367007105 (`all`, on `3ee9225`, documentation only on top of `ab06d52`):
      `test-int` 204 PASS and 2 FAIL, both in stage 5, "Retention expiring during a PDF export": "expiry: the
      interrupted export is not delivered as a complete PDF" (`{'status': 200, 'body': 381630}`) and "expiry: a
      later export -> 404 or 410" (`200`). Everything else in `test-int` passed: `engine_check.py` and report stages
      1–4 (PDF 9.6 s, `memory.peak` 435 MiB, no OOM kill; client gone 1.3 s). Runner: kernel `7.0.0-1018-aws` (the
      `ab06d52` runs: `7.0.0-1020-azure`), 4 CPUs, 15 GiB, Docker 28.0.4, Landlock ABI 8 (`runner.md`). The other
      heavy jobs and the fast CI were green (§6.1).
    - **Timeline** (backend log of the `diagnostics-int` artifact, `log-dsp-backend-1.txt`; UTC). The stage-5
      analysis `6cf3a9d6…` reached `COMPLETED` at 18:00:43.187; with the test overlay's 60-s retention it expired at
      about 18:01:43.19. The old harness started the render when the truncated `retention_seconds_left` read 6, about
      6.6 s before the expiry; it saw the PDF child at 18:01:37.04. The complete PDF was delivered at 18:01:46.50,
      3.3 s after the expiry, and the later JSON export answered `200` at 18:01:46.81. The purge ran at the first
      retention pass after the expiry, at about 18:01:46.94 (its "purged (expired): cleanup confirmed" line at
      18:01:47.293), 3.75 s after the expiry, and logged no "export(s) in progress cancelled by the purge" line for
      that analysis: no export was in progress. The retention pass is `AnalysisManager.maintenance_loop`: it sleeps
      5 s, then runs one pass, so passes are about 5.35 s apart when a pass purges (its SonarQube cleanup).
    - **Classification: test defect** (the harness's timing assumption). The render had to outlast the start lead
      (up to 7 s, since the reading is truncated) plus one retention pass (about 5.35 s). The earlier runners rendered
      in 16.6 s; this one in about 10 s, so the render ended before the purge. The product behaved as specified:
      FR-RET-01's acceptance is "gone by 60:00 + 30 s" (REQUIREMENTS.md), and the analysis was gone 3.75 s after the
      expiry. The one-pass grace that this exposed is presented below.
    - **Fix, `5be7ff9`** (`deploy/tests/report_check.py` only):
      - stage 2 returns its render time, and stage 5 starts the render (render time − 5 s)/2 before the expiry,
        within 1.5–6 s (6 s when stage 2 gave no complete PDF), timed on the whole-second readings of
        `retention_seconds_left`;
      - after each attempt it waits for the purge (the API answering `404` or `410`), then reads the whole backend log
        until the purge's "(expired)" line; whether that analysis also logged "cancelled by the purge" tells whether
        the export was in progress;
      - an attempt where the pass landed outside the layout is repeated, at most three attempts, only when the timing
        explains it: the render ended first and the analysis was gone within one pass + 2 s of the expiry (the next
        lead 1.5 s shorter), or the pass came before the PDF child was seen, found the export in progress and the
        export was not delivered complete (the next lead 1.5 s longer). The next expiry is shifted by a third of a
        pass. A repeated attempt never counts as a pass, and the last attempt is checked as it is;
      - the earlier checks are unchanged, and one is added: "expiry: the retention pass found the export in progress";
    - **Stricter, not weaker.** Every earlier check remains. The new check also requires the backend's own record
      that the purge found the export in progress, so a download left incomplete for another reason no longer
      passes. A retry happens only for an attempt that did not reach the case under test and whose timing explains
      it; it never counts as a pass, and the last attempt is checked as it is. An export delivered complete is retried
      only when the purge found no export in progress and came within one pass + 2 s of the expiry; a later purge goes
      to the checks, so an export that kept the analysis past its expiry fails them. The other retry, for a pass that
      came before the PDF child was seen, needs the purge to have found the export in progress and the download to be
      incomplete; it has no timing guard (its reading comes after the harness has waited up to 30 s for the child).
      The forced-miss run below shows that a scenario never reached fails.
    - **Reviews.** Two independent adversarial reviews agreed with the classification and found no false-pass path.
      Their should-fix items were applied before the commit: a whole-log read instead of a `--since` window cut on the
      Windows clock; the end anchor (the purge's "(expired)" line); the timing guard (one pass + 2 s); the "child not
      started" retry only for an export not delivered complete; the phase shift of the next expiry.
    - **Local verification** (the running stack, the images of runs 1–4, the backend container started at 10:18:54
      with `RestartCount` 0, the harness from the working tree; local time, −03:00):
      - run 5 (15:20–15:22, `local_report_fix.log`, the first version of the fix): every check passed; stage 5 on
        attempt 1, lead 6.0 s, the purge found the export in progress, the export answered `410`, a later export
        `404`; PDF 17.9 s; `memory.peak` 501 MiB;
      - forced miss (15:31–15:34, `local_report_fix2.log`): stage 5 alone with the lead forced to 25–30 s (a local
        change, not committed). Attempts 1 and 2 were repeated (the analysis gone 0.1 s and 0.2 s after the expiry);
        attempt 3 failed "the retention pass found the export in progress" (`False`) and "not delivered as a
        complete PDF" (`200`), as designed: a scenario never reached does not pass;
      - run 6 (15:34–15:36, `local_report_fix2.log`, the final harness, committed as `5be7ff9`): stage 5 passed on
        attempt 1 (lead 5.9 s; the API answered `404`/`410` by 2.9 s after the expiry; the purge found the export in
        progress; `410`; a later export `404`); PDF 16.7 s. The stage-2 check "backend: memory peak below its 512 MiB
        limit" failed at 512 MiB; "no OOM kill during the export" passed (`0, 0`);
      - 15:37 (`local_memevents.log`): one more 10,000-finding PDF, stage 2 alone (16.4 s): `memory.events` `max` 54
        before and after (no limit hit during that render), `oom_kill` 0; `memory.current` 245 → 220 MiB, `anon`
        187 → 164 MiB, `file` 50 MiB;
      - `make check` on the working tree just before the commit: PASS (`check_r9.log`, 15:38:34).
    - **The run-6 memory failure: environment.** The 512 MiB is the cgroup's cumulative peak in one long-lived
      container (runs 3–6, `test-browser`, `test-perf` and the forced run since 10:18; when the 54 limit hits
      happened is not recorded, and §9 derives a narrower window from the readings); CI and a fresh `make up` start
      a new container. It is still evidence for H-33,
      ADR-035 item 11 and RR-11: locally, under repeated 10,000-finding renders in one container, the margin is gone
      (54 limit hits, no OOM kill). Not gate evidence. A possible harness improvement, not implemented: also assert
      no memory-limit hit during the export (the `memory.events` `max` delta).
    - **Product behaviour for the owner** (not a defect under FR-RET-01; found by the reviews). `AnalysisManager.get()`
      and `open_export` do not check `retention_expires_at`, so an expired analysis (its results and its exports) stays
      served until the next retention pass, up to about 5 s after the expiry plus the time the retention passes spend
      purging other analyses (about 0.35 s per purge with a SonarQube cleanup in the CI backend log, where a pass
      that purged two analyses was followed by the next about 5.7 s after its start), while `retention_seconds_left`
      reads 0. In run 48367007105 a complete PDF was delivered 3.3 s after the expiry and a JSON export 3.4–3.6 s after
      it. This one-pass grace was not documented (RUNBOOK §10.2 said that exports work only while the analysis is
      retained; THREAT-MODEL T-43 names the purge as the boundary). RUNBOOK §10.2, SECURITY §9 and THREAT-MODEL T-43
      (§5) now record it as observed behaviour, with the decision open. Options: document the grace, or fail closed at
      `retention_expires_at` in `get()` and `open_export` (a product change). The owner decides (§14).
    - **Known harness limitation** (pre-existing; found by the reviews): stages 4 and 5 do not assert that the
      interrupted download ended promptly after the purge, that is, that the child was killed rather than left to
      finish. The in-process tests of `test_report_api.py` cover the kill (§6.3, §8).
    - **Pending.** The documentation commit that records this follows `5be7ff9` and becomes the PR head. Its fast CI,
      then the heavy `int` group, then `all` have not run yet (§14).

## 11. Residual risks

| ID | Risk | Status |
|---|---|---|
| RR-10 (new) | Compromised PDF renderer in the backend container: code execution in the child (for example a memory-safety defect in Pango, HarfBuzz or fontTools reached through finding text) runs as the API's uid in every namespace of the backend container | P Low, I High. Recommendation: do not accept as is; take ADR-035 options 2, 3 and 5 (5 subject to H-34) and accept the remainder explicitly. **Owner decision pending** |
| RR-11 (new) | The API can still be the OOM victim at the backend's 512 MiB | P Low, I Medium. Recommendation: accept, on condition that H-33 holds on the reference host; otherwise raise the backend's `mem_limit` first. **Owner decision pending** |
| RR-12 (new) | A PDF child that asyncio fails to register is left, with no input, until the backend restarts | P Low, I Low. Recommendation: accept with the RUNBOOK §10.3 check. **Owner decision pending** |
| RR-4 | Memory not scrubbed | Accepted, unchanged. Now also covers the export snapshot and the PDF child's memory, returned when it exits, not scrubbed |
| T-45 | Bidirectional-text spoofing in exports | Open, not mitigated. Phase 06/07 review |
| Downloaded exports | A saved file outlives the 60-minute retention | The user's responsibility (SECURITY §9) |
| RR-9 | Provider token valid after disconnect | Accepted at the Phase 04 gate, with the UI notice (Phase 06) as its condition; recorded on this branch by `866efec`. Not Phase 05 work |

**RR-10 in detail** (THREAT-MODEL §6; ADR-035 consequences). Measured in review with code injected at the child's
Python start, with the compose flags (`r5_reviews.txt`, `r5_summary.txt`):
- the child shares every namespace with the API;
- it can lower its own `oom_score_adj` to 0 (-1 is refused) and raise the API's to 1000, which made the API the OOM
  victim;
- `prlimit(2)` lowered the API's hard `RLIMIT_NOFILE` to 777, irreversibly; an `RLIMIT_CPU` of 2 s made the kernel
  `SIGKILL` PID 1 (exit 137), although a `SIGKILL` the child sends to PID 1 is dropped; a `SIGTERM` reached Uvicorn's
  handler;
- `/proc/<API>/environ` is readable; `/proc/<API>/mem` was refused only because Yama `ptrace_scope` is 1;
- in `/tmp` it read an API file of mode 0600 and truncated another; it created empty files, directories, symlinks
  and FIFOs; writing data fails (`EFBIG`);
- it can connect to the API's loopback listener;
- it forked 124 processes before `EAGAIN`, after which the API could not start threads;
- a `setsid()` grandchild survived `job.kill()`, reparented to PID 1;
- control: with `prctl(PR_SET_DUMPABLE, 0)` in the API, the score write, `environ` and `mem` were refused; `prlimit`,
  `/tmp`, the loopback and the pids limit stayed open.

Derived, not measured (H-35): `/run/secrets` readable (modes 0444 and 0644, `bootstrap.sh`); the scanner's internal
API callable as the backend, because the ADR-027 peer checks cannot tell the child from the API; SonarQube
administration on `core`; direct Internet access through the non-internal `egress` bridge; `mem` readable at
`ptrace_scope` 0; a `setsid()` grandchild keeping all of this until the container restarts.

**RR-11 in detail.** Review: the API was killed in 4 of 38 runs at about 0.8–1.5 MiB free with the child already at
1000, and in none of 74 runs at 2 MiB or more. Badness from one kernel dump: API 132,638, child 132,576. The earlier
`preexec_fn` launch lost the API in 18 of 18 runs at about 1 MiB. At `oom_score_adj` -500 for the backend (not
applied), the child was killed in 16 of 16 runs at about 1–1.7 MiB. Stalls of 0.1–0.5 s injected during the spawn made
no difference with `choom`. The container restart after an API kill is derived (H-35). Source: `r5_reviews.txt`,
`r5_summary.txt`.

**RR-12 in detail.** Review, injected `pidfd_open` `EMFILE`: `500 EXPORT_FAILED` and the slot freed, but the child
stayed alive, waiting on stdin at position 0 (no report data), 59,384 kB resident, 1 of 128 pids (`r5_reviews.txt`).
Accumulation across repeated failures is derived, not measured. No mitigation in code; RUNBOOK §10.3 gives the
command that lists PDF children and says when to restart the backend.

**ADR-035 options** (none applied; each changes a security control or the container configuration):
1. accept as documented;
2. `prctl(PR_SET_DUMPABLE, 0)` in the API at startup, as the scanner worker does;
3. an orphan sweep by the API (PID 1) after each PDF job, with its own negative test;
4. `oom_score_adj: -500` for the backend container (RR-11 only; it changes the host-level OOM order, and a
   compromised child could lower its own score to -500 too);
5. the PDF child under the ADR-029 Landlock launcher (H-34).

A separate uid for the child is not possible: it needs `CAP_SETUID` or a setuid helper.

## 12. Pending hypotheses

| ID | Status |
|---|---|
| H-33 | 10,000-finding PDF within the backend's 512 MiB on the reference host, without an OOM kill. **Measured in CI and locally** on the current launch (§9): CI `int` group, 16.6 s in both `ab06d52` runs and 9.6 s on `3ee9225`, `memory.peak` 434, 435 and 435 MiB, no OOM kill; locally, six runs, up to 39.4 s, `memory.peak` 461, 481, 487, 496, 501 and 512 MiB, no OOM kill. **Locally the margin is gone:** run 6's stage-2 reading showed the cumulative peak of one long-lived container at the limit, with 54 limit hits (`memory.events` `max`, read at 15:37) and no OOM kill (§10.15; that check's failure is classified environment). Reference host: Phase 08. Not a validated bound. No repository test exercises an OOM kill |
| H-34 | The Landlock launcher would restrict the child's signals, ptrace, filesystem access and TCP, but not `prlimit(2)` on the API or the pids limit. **Not measured**; only if the owner picks that option |
| H-35 | Derived consequences of code execution in the child and of an API OOM kill. **Not measured**, validation not planned (owner decision on RR-10); RR-10 is assessed as if every consequence holds. Exception, the restart: if the backend does not restart after the API is killed, it stays down until `make up`, and RUNBOOK §10.3 must then tell the operator to look for a stopped container |
| H-32 | Confirmed in Phase 04; a precondition of the heavy groups. **Still holds** on the Phase 05 heavy runs (48315991609, 48317876620): `ubuntu-24.04` (Ubuntu 24.04.5 LTS), 4 CPUs, 15 GiB, 3 GiB of swap, cgroup v2, Docker 28.0.4, Landlock ABI 8 in an unprivileged container; kernel `7.0.0-1020-azure`, except `test-sec` of run 48317876620 on `7.0.0-1018-aws`. Also on run 48367007105 (`3ee9225`): Landlock ABI 8 on every heavy job; kernel `7.0.0-1018-aws` for `test-int` and `test-gate`, `7.0.0-1020-azure` for the others |
| H-07 | Confirmed in Phase 01 (Docker Desktop's VM at 1048576 with no host change). **Not stable on this workstation:** on 2026-12-09 the VM reported 1048576 at 01:29 and 262144 at 11:23, after the 10:12 reboot, and the preflight blocked a local rebuild (§10.13). The cause is not established; hypothesis, not tested: the WSL2 VM and its kernel settings are shared by every WSL distribution, so the earlier 1048576 may have come from another WSL distribution, not from Docker Desktop (§10.13). The restore methods in RUNBOOK §6.2 come from Elastic's documentation and were not tested here |
| H-31, H-06 | Phase 04 gate housekeeping by `866efec`: H-31 not pursued (ADR-030 option C); the H-06 entry cites ADR-032 as approved |
| H-11…H-14 | Unchanged: not tested, they need real registrations (owner action, RUNBOOK §9.5–9.6); not affected by Phase 05 |
| H-16b, H-18, H-20, H-26, H-28, H-30 | Unchanged from earlier phases and not affected by Phase 05: H-16b and H-26 open; H-18 (large trees), H-20 (arm64) and H-30 (native Linux, VPS, Azure) in Phase 08; H-28 supported, not proven, validated continuously by `sec` (234 PASS, 0 FAIL on `ab06d52`) |

H-33, H-34 and H-35 were registered in `ab06d52`. IMPLEMENTATION-PLAN ("Phase 05 outcomes"), in the commit that adds
this report, records H-33's CI outcome next to its local one, a Phase 05 row for H-32 with this run's runner probe,
and a Phase 05 row for H-07 (§13, docs).

## 13. Acceptance criteria

IMPLEMENTATION-PLAN, Phase 05:

| Criterion | Status |
|---|---|
| FR-RES-01/02 | Met (since Phase 03) |
| FR-RES-03 (filters, sorting, paging) | **Partly.** API met (§6.3; fast CI green, local `make check`; `report_check.py` stage 1 on the stack: CI `int` green in both runs, and locally). UI: Phase 06 |
| FR-RES-04 (per-tool view) | **Partly.** API `/tools/{tool}` met (fast CI green, local `make check`; `report_check.py` stage 1 on the stack: CI `int` green in both runs, and locally). UI: Phase 06 |
| FR-RES-05 (SonarQube link) | **Partly.** The live `sonarqube_url` is in the summary, and per-finding SonarQube links (`sources[].url`) are in the findings API, while the analysis is retained; the exports drop both by design (ADR-035 item 3) (fast CI green, local `make check`). UI: Phase 06 |
| FR-RES-06 (masking) | Met for the API and the exports (fast CI green, local `make check`). UI: Phase 06 |
| FR-RES-07 (versions, vulnerability DB) | Met in the exports (fast CI green, local `make check`). UI: Phase 06 |
| FR-RES-08 (suppressions, S) | **Partly.** API side met and tested: the `suppressed_in_source` count and the `suppressed` filter (fast CI green, local `make check`). The "suppressed" flag line in the HTML is implemented but has no test (§6.3). UI: Phase 06 |
| FR-EXP-01 | Met in-process: validation, drift, required fields, the schema route (fast CI green). On the stack the schema is served and the export carries `schema_version` "1", without validation against the schema (CI `int` green). ADR-035 item 1 revises ADR-011's field name (`schema_version`); owner confirmation pending (§10.5, §14) |
| FR-EXP-02 | Met: self-contained, scriptless, CSP-hashed, ST-XSS-02 (fast CI green, local `make check`); on the stack, en and pt-BR with 10,000 findings (CI `int` green in both runs, and locally) |
| FR-EXP-03 | **Partly.** Deny-all fetcher and fail-closed render: met (fast CI green, local `make check`). 10,000 findings in ≤ 60 s: within target in CI (`int`: 16.6 s in both `ab06d52` runs and 9.6 s on `3ee9225`, `memory.peak` 434, 435 and 435 MiB, no OOM kill) and locally (six runs, up to 39.4 s; `memory.peak` up to 512 MiB, the limit, in run 6, cumulative, with no OOM kill, §10.15); reference host Phase 08 (H-33, §10.2). Owner confirmation of ADR-035 items 6 and 11 pending |
| FR-EXP-04 | Met (fast CI green, local `make check`) |
| FR-EXP-05 | Met (audit hook; streamed, `no-store`; no file in the backend or nginx tmpfs; read-only roots): in-process in the fast CI, on the stack in the CI `int` group (both runs), and locally |
| FR-COV-02 | **Partly.** Met in all three exports (fast CI green, local `make check`). UI: Phase 06 |
| FR-COV-03 | **Partly.** Met in the exports: JSON, HTML and the PDF's laid-out text (fast CI green, local `make check`; `report_check.py` stage 1 on the stack: CI `int` green in both runs, and locally). UI: Phase 06 |
| Exports make no external requests | Met for the renderer and the HTML (fast CI green, local `make check`): the hostile PDF renders with no socket and no fetcher call, any resource reference aborts the render, the production command fetches nothing, and the HTML has no URL attribute and a CSP meta. Code running in a compromised child is not bound by the fetcher and has egress (RR-10, derived, H-35) |

The owner's brief:

| Item | Status |
|---|---|
| Blocked during `PURGING`; no race with cleanup or Discard | Met (in-process race tests: fast CI green, local `make check`; `report_check.py` stages 4–5 on the stack: CI `int` green in both `ab06d52` runs, and locally in six runs) except in two residual cases awaiting the owner: RR-10 point 5 (compromised child, `setsid()` grandchild) and RR-12 (no compromise: an unregistered child left without input). It also relies on the two assumptions of §10.12 (examined in review and set aside). On `3ee9225` stage 5 failed because its render ended before the purge: a test defect, fixed in `5be7ff9` and verified locally (§10.15); the PR head's `int` run is pending. An expired analysis stays served until the next retention pass, up to about 5 s plus the time the passes spend purging (the one-pass grace, §10.15): the owner decides |
| Does not extend the retention | Met (in-process: fast CI green, local `make check`; stage 2 on the stack: CI `int` green in both runs, and locally) |
| On demand, streamed, `Cache-Control: no-store`, never persisted | Met, with the caveats of §10.6 (in-process: fast CI green, local `make check`; stages 1–2 on the stack: CI `int` green in both runs, and locally) |
| Tests: JSON Schema, ST-XSS-02…04, FT-COV-03 (exports), consistency, masking, no external requests, no persistent files, races | Implemented (§6.3). Results on `ab06d52`: fast CI green (run 48315980009); `int` green, 207 PASS, 0 FAIL (runs 48315991609 and 48317876620). On `3ee9225`: fast CI green (run 48367008611); `int` 204 PASS, 2 FAIL in stage 5 (run 48367007105; a test defect, fixed in `5be7ff9`, §10.15). The PR head's runs are pending |
| ST-XSS-01 | Pending (Phase 06) |
| 10,000-finding PDF performance | Within target in CI: 16.6 s in both `ab06d52` `int` runs and 9.6 s on `3ee9225`, `memory.peak` 434, 435 and 435 MiB of 512 MiB, no OOM kill. Locally: six runs, 16.7–39.4 s, `memory.peak` 461–512 MiB; the margin is gone (run 6: the cumulative peak at the limit, 54 limit hits, no OOM kill; §10.15). Reference host: Phase 08 (H-33). Owner confirmation of ADR-035 item 11 pending |
| VERSIONS.md: pinned versions, hashes and licences | **Partly.** Python packages: met. Debian packages: versions pinned and licences recorded (VERSIONS.md, in the commit that adds this report; §10.7); their transitive dependencies are still not pinned |
| Dependencies approved | **Pending:** ADR-035 items 5 and 10 are proposed |

Completion gate:

| Item | Status |
|---|---|
| `make check` on the commit | Met: green in the fast CI (run 48315980009, merge ref `dca1b63`, tree equal to `ab06d52`). A local PASS exists on the working tree just before the commit batch (`check_r6.log`; its equality with `ab06d52` is not recorded, §10.13); local counts on a clean `ab06d52` tree: backend 638 and scanner 432 tests passed (§6.2). Also green on `3ee9225` (run 48367008611); a local PASS on the working tree just before `5be7ff9` (`check_r9.log`); the PR head's fast CI is pending |
| Security and integration tests; heavy GitHub Actions groups | **Met on `ab06d52`; pending on the PR head.** On `ab06d52`: `int` alone green (run 48315991609: 207 PASS, 0 FAIL); `all` green (run 48317876620): `sec` 234, `int` 207, `tools` 122, `sources` 70, `gate` 36 PASS, each with 0 FAIL. On `3ee9225` (run 48367007105, `all`): `sec` 234, `tools` 122, `sources` 70, `gate` 36 PASS, each with 0 FAIL; `int` 204 PASS, 2 FAIL in `report_check.py` stage 5, a test defect fixed in `5be7ff9` (§10.15). The PR head (the documentation commit after `5be7ff9`): not run yet; `int` first, then `all` |
| One commit SHA for every result | **Met for `ab06d52`, not yet for the PR head.** Every gate (CI) result of `ab06d52` comes from that one commit (fast CI 48315980009 on the merge ref `dca1b63`, same tree; heavy-tests 48315991609 and 48317876620). Not for the local results: `make check`, `report_check.py` runs 1–6, the one-CPU bench, `test-browser`, `test-perf` and the image sizes ran on working trees or on images built before the commit (§10.13); only the test counts come from a clean `ab06d52` tree (§6.2). After `ab06d52`: `3ee9225` (documentation only; its heavy `int` job failed, §10.15), `5be7ff9` (`deploy/tests/report_check.py` only) and the documentation commit that records this, which becomes the PR head. The product code is that of `ab06d52`, but the harness changed, so the gate needs every group green on the new head: its fast CI, then `int`, then `all` have not run yet (§14) |
| No weakened control | Met: no diff in `scanner/`, compose, nginx, `frontend/` or `.github/`; no test file from `main` changed (the branch only adds test files); `.gitleaks.toml` unchanged; coverage floors only raised (`app/reporting/*` joined the 90 % group); no ADR-035 option applied; no skip or xfail marker in the report tests. `5be7ff9` changes `deploy/tests/report_check.py`, added on this branch, and makes stage 5 stricter, not weaker: every earlier check stays, a check is added (the purge found the export in progress, from the backend log), and a repeated attempt is allowed only when the timing explains a miss, never counts as a pass, and the last attempt is checked as it is; the forced-miss run fails as designed (§10.15) |
| Full diff review | Done in adversarial review rounds (§10.12); their evidence is outside the repository |
| Docs updated | Met. `ab06d52` updated 11 files. The commit that adds this report carries the doc-sync: IMPLEMENTATION-PLAN ("Phase 05 outcomes" heading, H-33 with the CI figures, new Phase 05 rows for H-32 and H-07, the implementation status linking this report, the CI figures in the status bullets, "open before the gate" item 1 done and items 4–7 aligned with §14), RUNBOOK (§6.2: `vm.max_map_count` found at 262144 after the reboot, the hypothesis on its cause, how to check and restore it; §10: link to this report, the CI figures in §10.3 and §10.5's reference to them), SECURITY (header; the §5.6 "Not tested" line on the memory bound; the CI figures in §5.6 and §9), TESTING-STRATEGY (two status lines; §6a's CI results with commit and run IDs), THREAT-MODEL (T-43 and T-44 test rows: CI green; T-44 with the CI figures), DECISIONS (ADR-035 item 1 states that it revises ADR-011's field name, and the index row, the header, the heading and the preamble of ADR-035 say so; item 11 with the CI figures), ARCHITECTURE (status header links this report), ROADMAP (status), README (docs table), CLAUDE.md (link to this report) and VERSIONS.md (licence column for the Debian packages). It also adds the fourth local `report_check.py` run (496 MiB, 16 MiB of margin, with the image provenance of §10.13) where the local figures are quoted, says that runs 3 and 4 both ran after the reboot, and no longer attributes the bench's 34.6 s to an image rebuild: ADR-035 item 11 (DECISIONS.md, proposed), IMPLEMENTATION-PLAN, RUNBOOK §10, SECURITY, TESTING-STRATEGY §6a and THREAT-MODEL (T-43, T-44). **The documentation commit after `5be7ff9`** records the stage-5 failure on `3ee9225`, its fix, local runs 5 and 6 and the memory events (§10.15): this report (header, §1, §3, §6.1, §6.3, §7, §8, §9, §10.2, §10.3, §10.13, §10.15, §12, §13, §14); TESTING-STRATEGY (§6a's local figures and CI paragraph; the `make test-int` row's stage 5); SECURITY (§5.6's figures; §9: the one-pass grace, stage 5, the local runs and the `3ee9225` failure); THREAT-MODEL (the T-43 and T-44 rows of §5); IMPLEMENTATION-PLAN (H-33; the Phase 05 tests and acceptance criteria; "Open before the gate" items 1, 2 and 7, and a new item 8); DECISIONS (ADR-035 item 11 and its Consequences, proposed); RUNBOOK (§10.2: the one-pass grace as observed behaviour, the owner's decision open; §10.3: the memory paragraph and `memory.events` `max`) |
| This report with GO/NO-GO | §14 |
| PR from draft to ready | Pending: PR #2 stays a draft until the fast CI and every heavy group are green on the same commit, the PR head (CLAUDE.md workflow rule 11). The runs on `3ee9225` were not (`test-int` failed, §10.15); the runs on the documentation commit after `5be7ff9` have not run yet |

Global constraints:

| Constraint | Status and evidence |
|---|---|
| No merge, release, tag or push to `main` | Met: `origin/main` is still `0fc49a6`, the owner's merge of PR #1 (2026-12-08); no tag exists; PR #2 is a draft, not merged |
| No unapproved dependency or service | No new container, service, network, volume or database (§5). Jinja2 and WeasyPrint are approved by name (ADR-011, ADR-020); the 11 Python packages they require, the four Debian packages and the reliance on util-linux `choom` await ADR-035 items 5 and 10 (**pending**, §4) |
| Stop and present alternatives for an architecture change, a new dependency or a weaker control | Met: ADR-035 options 2–5 (each changes a control or the container configuration) are presented and none is applied (§11); a chunked render with `pypdf` was not added (§4) |
| Repository free of secrets and local reports | Gitleaks over the full history (fast CI run 48315980009: "no leaks found"; on `3ee9225`, run 48367008611: the secret-scan job succeeded; the PR head's run is pending); `deploy/secrets` git-ignored and untracked (§6.2); local and review logs and harnesses not committed; the tests use synthetic fixtures only |
| Never claim physical erasure | Met: exports are never written to a file, and memory is not scrubbed (RR-4, now also the export snapshot and the PDF child); SonarQube remanence (RR-3) is unchanged; no erasure is claimed |

## 14. GO / NO-GO

**Technical GO for human review, only if the PR head's runs come back green.** Every gate check is green on
`ab06d52`. On `3ee9225` (documentation only) the heavy `test-int` job failed in `report_check.py` stage 5: a test
defect, fixed in `5be7ff9` and verified locally, not yet in CI (§10.15). The documentation commit after `5be7ff9`
becomes the PR head; its fast CI and heavy runs (`int` first, then `all`) have not run yet. If any of them fails, this
is NO-GO until it is fixed. The approval also depends on the owner's decisions below; nothing is merged and Phase 06
has not started.

Conditions the owner must decide:
1. **ADR-035** (proposed) as a whole, in particular:
   - item 6: the PDF cap (10,000 findings, most severe first, with a banner; rule appendix 300 entries × 600
     characters);
   - item 11: the memory margin of a 10,000-finding PDF (77–78 MiB in CI; H-33), or one of its options: raise the
     backend's `mem_limit`, lower the cap, or a chunked render merged with `pypdf` (a new dependency). New local
     evidence (§10.15): in one long-lived backend container, repeated 10,000-finding renders brought the cumulative
     `memory.peak` to the 512 MiB limit, with 54 limit hits (`memory.events` `max`) and no OOM kill. It is not gate
     evidence (CI and a fresh `make up` start a new container), but it strengthens the case for choosing one of item
     11's options before Phase 08 rather than relying on the margin; the choice is the owner's;
   - item 10: the dependencies that ADR-011 and ADR-020 do not name (11 Python packages, four Debian packages), and
     item 5's reliance on util-linux `choom` and `prlimit` from the base image;
   - item 1: `schema_version` instead of ADR-011's `schemaVersion` (§10.5).
2. **RR-10** (compromised renderer): accept as documented, or ADR-035 options 2, 3 and 5 (H-34). Recommended: do not
   accept as is.
3. **RR-11** (the API as the OOM victim): accept on condition that H-33 holds on the reference host, or option 4
   (`oom_score_adj: -500`), or a higher `mem_limit`.
4. **RR-12** (an unregistered child left): accept with the RUNBOOK §10.3 check, or the orphan sweep (option 3).
5. **T-45** (bidirectional-text spoofing): open; confirm its deferral to the Phase 06/07 review.
6. **VERSIONS.md gaps:** the Debian packages' licences are now recorded (the `Files: *` stanza of the seven
   machine-readable copyright files, and the free-form permission notice of libfontconfig1's; the project's reading,
   not a legal review), but their transitive dependencies are still not pinned (as for the scanner's git). Pyphen's
   bundled hyphenation dictionaries come from LibreOffice and may carry narrower licences than Pyphen's code; the
   platform's reading (MPL-1.1 or LGPL-2.1, no copyleft obligation) is not a legal review (§4, §10.7).
7. **Process deviations** (§10.13), which only the owner can accept: regression tests that landed in later commits
   than their fixes (CLAUDE.md workflow rule 8); ADR-035, T-43…T-45, RR-10…RR-12, H-33…H-35 and the VERSIONS.md
   entries committed after the code that cites them, and the new dependencies committed before ADR-035 is approved
   (process rules 4 and 7); commit messages of `39d165c`, `86d7b66` and `1582480` that carry superseded or refuted
   statements and cannot be corrected without a force-push; `make check` run on the working tree before each commit
   batch, not on each commit, so no branch commit before `ab06d52` is recorded as passing it alone (§10.13;
   CLAUDE.md workflow rule 2). Acknowledge them, or ask for a different remedy.
8. **The one-pass retention grace** (§10.15; not a defect under FR-RET-01): `get()` and `open_export` do not check
   `retention_expires_at`, so an expired analysis (its results and its exports) stays served until the next retention
   pass, up to about 5 s after the expiry plus the time the retention passes spend purging other analyses (about
   0.35 s per purge with a SonarQube cleanup), while `retention_seconds_left` reads 0. In run 48367007105 a complete PDF
   was delivered 3.3 s after the expiry and a JSON export 3.4–3.6 s after it. Either accept and document it (RUNBOOK
   §10.2 now records it as observed behaviour), or fail closed at `retention_expires_at` in `get()` and `open_export` (a
   product change, with its own test).

Known harness limitation, not an owner decision (pre-existing; §6.3, §10.15): stages 4 and 5 of `report_check.py` do
not assert that the interrupted download ended promptly after the purge (that the child was killed rather than left to
finish); the in-process tests of `test_report_api.py` cover the kill.

Note: `test-browser` and `test-perf` ran locally after the draft and passed (§10.14): 26 browser checks (13 in Edge
158, 13 in Firefox 162); stack peaks of 3,066 MiB (PT-02b) and 3,844 MiB (PT-03), no OOM kill. They are not gate
evidence, and the images they ran on were built before `ab06d52` (frontend container from 2026-12-08; provenance per
image in §10.13). A local rebuild first needs the owner to restore the WSL VM's `vm.max_map_count` (RUNBOOK §6.2).

Pending before the gate, not an owner decision:
- done: every CI group green on `ab06d52` (fast CI 48315980009; heavy-tests 48315991609 and 48317876620);
- done: the doc-sync of §13 ("Docs updated"), in the commit that adds this report (`3ee9225`);
- done, not green: the runs on `3ee9225`. Fast CI 48367008611 green; heavy-tests 48367007105 (`all`) green except
  `test-int`, which failed in stage 5 (a test defect); the fix is `5be7ff9`, verified locally (§10.15);
- pending, not run yet: on the PR head (the documentation commit after `5be7ff9`), the fast CI, then the heavy `int`
  group first, then `all`; their results to be recorded in PR #2;
- then, only if they are all green on that commit, PR #2 from draft to ready. Do not merge.

Still open from Phase 04, not affected by Phase 05: the real GitHub App and Entra registrations (ST-PRV-03,
H-11…H-14), the Phase 04 report's condition 2 (owner action).

Phase 06 has not started and needs explicit approval. It starts only after the owner approves the Phase 05 gate and
merges PR #2, on its own branch `feat/phase-06-frontend-ux`.

## 15. Addendum (2026-12-10): gate runs, approval and owner decisions

This section was added after the gate. Sections 1–14 are unchanged, except one corrected sentence in §10 item 10
(below).

**Runs on the PR head, `684d09d`** (the documentation commit after `5be7ff9`; §6.1 lists it as "Not run yet"):

| Group | Where | Result |
|---|---|---|
| Fast CI: `make check` and Gitleaks over the full history | GitHub | **Green** (workflow `ci`, run 48383565142) |
| `test-int` alone | GitHub | **Green** (heavy-tests run 48383551116): 208 PASS, 0 FAIL |
| `test-sec`, `test-int`, `test-tools`, `test-sources`, `test-gate`, in `all` | GitHub | **Green** (heavy-tests run 48385449012): `sec` 234, `int` 208, `tools` 122, `sources` 70, `gate` 36 PASS, each with 0 FAIL |

In the two `test-int` runs the 10,000-finding PDF took 9.8 s and 10.2 s, with the backend's `memory.peak` at 435 MiB
of 512 MiB and no OOM kill; `report_check.py` stage 5 passed on its first attempt in both. So the fast CI and every
heavy group are green on one commit, `684d09d` (CLAUDE.md workflow rule 11). These results were recorded on PR #2
after the merge (its description and one comment). `test-browser` and `test-perf` stay local (ADR-034); no run of
them on `684d09d` is recorded.

**Gate.** The owner approved the Phase 05 gate on 2026-12-09 and merged PR #2 on 2026-12-10 (02:23 UTC; merge commit
`df09a4f`; the tree of `main` equals the tree of `684d09d`). Phase 06 has been in progress since 2026-12-10, on
`feat/phase-06-frontend-ux`.

**Owner decisions (2026-12-09), against the conditions of §14:**

| §14 item | Decision |
|---|---|
| 1. ADR-035 | **Approved as proposed.** The memory margin stays hypothesis H-33, to be measured on the reference host in Phase 08; no compose change |
| 2. RR-10 | **Not accepted as it is.** ADR-035 options 2, 3 and 5 (`prctl(PR_SET_DUMPABLE, 0)` in the API, the orphan sweep after each PDF job, the PDF child under the ADR-029 Landlock launcher, the last one subject to H-34) are to be implemented in Phase 07, with their own ADR and tests. None is applied yet |
| 3. RR-11 | **Accepted on condition** that H-33 holds on the reference host (Phase 08) |
| 4. RR-12 | **Accepted** with the RUNBOOK §10.3 check |
| 5. T-45 | **Not confirmed.** Its deferral is still open; T-45 stays open and not mitigated |
| 6. VERSIONS.md gaps | **Confirmed as known gaps** until the Phase 09 licence review: the transitive Debian packages are not pinned, and the licences of Pyphen's dictionaries are not legally reviewed |
| 7. Process deviations (§10.13) | **Not acknowledged.** Still open |
| 8. One-pass retention grace | **Fail closed at the expiry.** From `retention_expires_at` the analysis and its exports answer as expired, even before the retention pass purges them: a backend change on the Phase 06 branch, with its own test, to be recorded as a new ADR-036 (it refines ADR-035 item 7). Not implemented yet |

**Correction.** §10 item 10 said of everything it lists, "They were measured only in ad-hoc review harnesses". That
is true of the OOM kill, the RR-10 residuals and RR-12. It is not true of the CPU, address-space and open-file limits
being reached: no measurement of them is recorded, in review or elsewhere; they are only checked as set (SECURITY
§5.6, THREAT-MODEL T-44, RUNBOOK §10.5, TESTING-STRATEGY §6). The sentence is corrected in place.
