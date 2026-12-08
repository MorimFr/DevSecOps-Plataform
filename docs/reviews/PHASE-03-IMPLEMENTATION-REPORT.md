# Phase 03 — Scanner Integration: Implementation Report

> **Context**
> - Date: 2026-12-08. Phase 03 was authorized by the owner after the Phase 02 gate (ADR-029 Landlock and ADR-028
>   option C approved).
> - Branch `feat/phase-03-scanner-integration`: HEAD `f27f777` plus the uncommitted Phase 03 changes. Nothing was
>   committed, pushed or merged.
> - Author: AI assistant, for owner review.
> - Scope: the owner's "Phase 03 & Phase 04" brief, sections 2–8 (Phase 03). Source providers (Phase 04) are not part
>   of this report.
>
> **How the results were produced**
> - Every result in §6–§9 comes from **one consolidated run on one build of the final code** (§6). Results from other
>   builds, including the rehearsal run, are not used to approve anything.
> - Code fingerprint: SHA-256 over every file of `backend`, `scanner`, `frontend`, `shared`, `deploy` and the
>   `Makefile` (excluding `deploy/secrets`), taken at the start (12:40:37) and at the end (14:07:38) of the run: `09c9afc7bf79d59f` both times. The image IDs
>   at the end equal those at the start.
> - Workstation: Windows 11, Docker Desktop with Engine 29.7.2, WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, Docker
>   VM with 4.73 GiB of memory (WSL default, 50 % of 9.85 GB host RAM).
> - Raw logs: `reports/local/phase03/final/` (git-ignored, kept on the workstation). Rehearsal logs:
>   `reports/local/phase03/rehearsal/`.
> - Only generated synthetic repositories with random canary secrets were analysed. No real repository, no real
>   credential, no real provider account.
>
> **Shared host**
> - Port 3100 for the main stack (`DSP_PUBLIC_PORT=3100`) and a disposable project `dspgate` on 3101 for the gate test.
> - No foreign container was stopped, restarted or changed. No Windows, WSL2 or Docker Desktop setting was changed.

## 1. Executive summary

- **Built:** the five approved tools as independent, pinned and checksum-verified adapters, plus the SonarQube
  analysis lifecycle, the Trivy DB maintenance action, normalization, conservative dedup, masking and the effective
  coverage report. No tool was replaced. No isolation control was weakened to fit a tool. Where a tool needed a
  weaker sandbox (SonarJS needs to bind a TCP port), the capability stays off and the gap is reported (ADR-030,
  option C).
- **Run:** one consolidated run on one build of the final code (fingerprint `09c9afc7bf79d59f` at the start and at
  the end).
  - Static checks and unit tests: 10/10 checks passed (§6.2).
  - Hardening, network, swap and memory checks: all passed.
  - Engine integration: 129/129. Real-tool checks: 83/83. Browser checks: passed (Edge and Firefox).
  - Gate test: 26/26. Benchmarks: PT-02a passed, PT-02b passed (2,695 MiB), PT-03 passed (3,626 MiB with a 996 MiB snapshot).
- **Detection:** the synthetic vulnerable repository produced findings from every tool: 155 tool findings, 152
  after dedup. It is classified `PARTIAL`, because SonarQube cannot analyse JavaScript (ADR-030), and is never shown
  as complete.
  - The clean repository is `COMPLETED`, with the "no findings is not proof of absence" notice.
  - The malicious-configuration repository changed nothing.
  - No egress window opened and no tunnel was allowed during any analysis.
- **Open items for the owner:**
  - Approval decisions: ADR-030, ADR-031 and ADR-032, all Proposed.
  - Prerequisite not met: the workstation does not have the ≥ 6 GiB Docker VM that task 8 needs (R-27), so
    PT-02/PT-03 ran on a 4.73 GiB VM.
  - Open hypotheses: H-16b, H-31.
  - Tests deferred to Phase 04: the clone-based tests ST-EXEC-01…03 and ST-LINK-01.
- **Recommendation: GO.** The technical gate is recorded as approved, with the conditions in §14.

## 2. Implementations

### 2.1 Isolation prerequisites (brief §2)

| Requirement | Implementation | Evidence |
|---|---|---|
| Landlock ABI ≥ 6 | `scanner/engine/sandbox/confine.py`: minimum ABI 6 (filesystem with truncate, TCP connect/bind rules, signal and abstract-socket scopes). Below it the launcher exits 125 and the worker refuses new jobs. The workstation kernel offers ABI 7. | `test_isolation.py::test_landlock_is_available_with_the_required_abi`, `test_confine_refuses_an_insufficient_abi_and_bad_arguments`, `test_jobs.py::test_jobs_are_refused_below_the_required_landlock_abi`; `make test-int` "scanner kernel offers Landlock ABI >= 6 (7)" |
| Snapshot guard detects timestamps and extended attributes | `scanner/engine/sandbox/snapshot.py` records type, inode, size, mode, `mtime`, `ctime` and xattrs per entry. Mode, `mtime` and xattrs are restored. `ctime` is tamper evidence only: any change fails the tool and discards its output. | `test_snapshot_guard_restores_modification_times`, `test_snapshot_guard_restores_extended_attributes`, `test_snapshot_guard_restores_modes_and_counts_changes`; `make test-int` probe |
| Stop when integrity cannot be restored | A changed type, inode or size cannot be repaired. It raises `SnapshotIntegrityError`: the job fails and no further tool runs on that snapshot. | `test_executor_stops_when_the_snapshot_cannot_be_restored`, `test_jobs.py::test_lost_snapshot_integrity_fails_the_job` |

### 2.2 Tools and adapters (brief §3)

Each adapter (`scanner/engine/adapters/<tool>.py`) has:
- a command builder with platform configuration only (ADR-018);
- `applicability` and a `coverage_plan` per language, ecosystem or IaC type;
- run, parse and exit-code mapping, a per-tool timeout and a per-tool address-space limit (ADR-032 item 4).

Every tool runs in the job's own directory as `cwd` (outside the snapshot), under Landlock, with a scrubbed
environment, `shell=False`, `--` before paths and its process group killed on timeout or cancel.

| Tool | Version | Telemetry / updates off | Repository configuration ignored | Exit codes | Timeout | Severity mapping |
|---|---|---|---|---|---|---|
| Gitleaks | 8.30.1 | no network use (`--no-banner`, `--log-level`) | `--config` = platform file, `--gitleaks-ignore-path` = platform file; `gitleaks:allow` lines counted → `REDUCED` | `--exit-code 0` (findings never fail) | 600 s | every secret HIGH |
| Semgrep CE | 1.187.0, rules `a5ad1714f00c` (vendored) | `--metrics off`, `--disable-version-check`, `--oss-only` | `--config` = vendored rules; repository `.semgrepignore` files ignored (`--x-ignore-semgrepignore-files`, `--no-git-ignore`); `--disable-nosem` (suppressed findings reported, flagged) | no `--error`; 0/1 = success | 1800 s | ERROR→HIGH, WARNING→MEDIUM, INFO→LOW |
| Trivy | 0.76.2 | `--skip-db-update`, `--skip-java-db-update`, `--offline-scan`, `--skip-version-check`, `--disable-telemetry` | `--config`, `--ignorefile` = platform files | no `--exit-code` | 900 s | CRITICAL…LOW kept; UNKNOWN→INFO |
| Checkov | 3.4.11 | no API key, `--skip-download`, `--skip-results-upload`, `--download-external-modules false` | `--directory=<src>` single-token form, so a repository `.checkov.yaml` is never loaded; `#checkov:skip` reported as `suppressed_in_source` | `--soft-fail` | 1200 s | CRITICAL…INFO kept; unrated→MEDIUM |
| SonarQube (SonarScanner CLI) | 8.5.0.16571, server CB 26.12.0.136340 | server: telemetry and update centre off (Phase 01) | `-Dproject.settings=<platform file>` + `-D` overrides; `sonar.exclusions` includes `**/*.java`, `**/*.class`, `**/*.jar` | 0 = success; findings come from the server | 1800 s (+ CE wait) | BLOCKER→CRITICAL, CRITICAL/HIGH→HIGH, MAJOR/MEDIUM→MEDIUM, MINOR/LOW→LOW; hotspots by probability |

No tool executes repository code. There are no builds, installs, hooks, LFS, submodules, Helm/Kustomize rendering,
remote Terraform modules or `sonar.java.binaries`. Helm and Kustomize are not installed, so they are reported
UNAVAILABLE.

### 2.3 SonarQube (brief §4)

- **Per-analysis resources:**
  - A temporary public project `dsp-<analysis id>` is created through the backend's admin client (H-09).
  - A project analysis token is created right before `SCANNING`. It is passed in the body of the internal scan
    request, and to SonarScanner in its environment only. It is revoked as soon as the scan ends (ADR-032 item 3).
- **Compute Engine:** the backend waits for the CE task (`FINALIZING`). Then it reads:
  - issues, by type: vulnerabilities, bugs and code smells;
  - security hotspots;
  - measures and the quality gate.
- **Native UI:** every SonarQube finding links to `http://sonar.localhost:<port>/sonarqube/project/issues?...&open=<key>`
  and the summary links the dashboard (ADR-028 option C).
- **Deletion:**
  - Discard, expiry, cancel and failure delete the project and confirm its absence by search.
  - An unconfirmed deletion stays `PENDING`, is retried, and keeps the SonarQube origin closed (Phase 02, review 3.1).
- **SonarQube unavailable:** when the gate sees SonarQube unavailable, the tool is `FAILED` with its reason, the
  others run, and the analysis is `PARTIAL` (FT-FAIL-01).
- **No builds, no empty bytecode directories:**
  - Java, class and jar files are excluded.
  - No `sonar.java.binaries` or `sonar.java.libraries` appears in argv, the environment or the image's tool
    configuration.
  - Java, C# and VB.NET are reported UNAVAILABLE, Kotlin REDUCED.
- **SonarJS (JavaScript, TypeScript, CSS):** ADR-030 option C. The JS/TS bridge server needs to bind a TCP port,
  which Landlock denies. The sensor is pointed at suffixes that never occur, and the gap is reported as
  UNAVAILABLE. Semgrep still covers JS/TS, so this is not a SAST gap.
- **Temp residue:** after processing and after a restart, the temp directory holds no CE report and no file with a
  canary (§8.6).

### 2.4 Trivy vulnerability database (brief §5)

- **Update path:** only through the maintenance action, `POST /api/maintenance/vulnerability-db` (ADR-032 items 5
  and 7).
  - It opens a gateway window for the three Trivy registries only.
  - A confined standard-library fetcher pulls `trivy-db:2`, verifies the layer digest and size, and extracts only
    `trivy.db` and `metadata.json`.
  - The worker re-validates the files and promotes them by rename.
  - Trivy itself never gets network access.
  - No analysis can start while the window is open (409 `MAINTENANCE_IN_PROGRESS`).
- **DB version and age:**
  - `GET /api/maintenance/vulnerability-db` and every Trivy result carry the DB date, age, digest and schema.
  - A DB older than 7 days is flagged as stale, and the warning is listed with the results.
- **Licences:** licence scanning is off by default (`licenses: off` in the result metadata, Q-06).
- **Missing or incompatible DB:** Trivy is `FAILED` with an instruction to run the update. The other tools run and
  the analysis is `PARTIAL`.
- **Java index DB:** not fetched (ADR-031, proposed). JAR, WAR and EAR files are skipped and reported UNAVAILABLE.

### 2.5 Normalization and coverage (brief §6)

- **Schema:** `shared/dsp_common/findings.py` and `shared/schemas/Finding.schema.json`, with:
  - kind, category, severity, tool, rule, path, lines, CWE/CVE, package, fix version, links;
  - `suppressed_in_source` and `sources` (the tools that reported the finding).
  The schema-drift test keeps the JSON Schemas in step with the models.
- **Fingerprints and dedup:**
  - The fingerprint is a SHA-256 of category, kind, tool, rule, path, start line and package. No snippet is stored or
    hashed (ADR-032 item 1).
  - Cross-tool duplicates are merged only by the conservative correlation pass: same path, start line, kind and
    category, plus a shared CWE/CVE or both secrets.
- **Masking:** `shared/dsp_common/masking.py`.
  - Adapters never copy matched text. Gitleaks runs with `--redact`.
  - Free-text fields (title, description) are scrubbed by the shared finding constructor, which both the scanner
    adapters and the backend's SonarQube normalizer use.
  - The canaries never appear in results, status, timeline or logs (§8.3).
- **Effective coverage matrix:** the inventory finds the languages, ecosystems and IaC types. Each adapter's plan
  gives FULL, REDUCED or UNAVAILABLE per item. The backend assembles:
  - the per-tool coverage;
  - the gaps (content that no tool covered);
  - the ignored repository configuration;
  - the edition limitations.
- **Classification:** ADR-023 with `status_from`. A tool with any coverage entry that is not FULL is `LIMITED`, and
  any `LIMITED`, `FAILED` or `TIMED_OUT` tool makes the analysis `PARTIAL`. All tools `NOT_APPLICABLE` gives
  `FAILED`, and a user cancel gives `CANCELLED`.
- **"No findings ≠ no vulnerabilities":** every result carries the notice that an empty list is not proof of
  absence.

## 3. Files modified

Uncommitted changes on `feat/phase-03-scanner-integration`. Tracked files: 52 changed, +3,249/−238 lines. 38 new
files, plus the edits to this report and the docs below.

| Area | Files |
|---|---|
| Scanner adapters (new) | `scanner/engine/adapters/{gitleaks,semgrep,trivy,checkov,sonarqube,common,real}.py` |
| Scanner engine | `adapters/base.py`, `adapters/fake.py`, `adapters/fake_tool.py`, `executor/sequential.py`, `inventory.py`, `jobs.py`, `sandbox/confine.py`, `sandbox/snapshot.py`, `worker_api/app.py`, `__main__.py`; new `vulndb.py`, `vulndb_fetch.py` |
| Scanner tools (new) | `scanner/tools/install_tools.py`, `scanner/tools/config/*` (platform configs), `scanner/tools/{semgrep,checkov}/requirements.{in,lock}` |
| Scanner image | `scanner/Dockerfile`, `scanner/Dockerfile.dockerignore` |
| Backend | `analyses/manager.py`, `api/routes.py`, `core/logging.py`, `egress/policy.py`, `internal/scanner.py`, `main.py`, `sonar/gate.py`; new `coverage/matrix.py`, `findings/normalize.py`, `findings/sonar.py`, `sonar/analysis.py`; `backend/Dockerfile` (coverage floor on `findings`) |
| Shared | `dsp_common/contracts.py`; new `dsp_common/findings.py`, `dsp_common/masking.py`; 10 schemas changed, 3 new (`ScanRequest`, `VulnDbInfo`, `VulnDbUpdateRequest`) |
| Tests | new `scanner/tests/{test_real_adapters,test_vulndb,test_coverage_examples}.py`, `backend/tests/{test_findings,test_sonar_analysis,test_sonar_flow}.py`; changed `test_classification.py`, `conftest.py`, `test_isolation.py`, `test_jobs.py`, `test_workspace.py` |
| Deploy | `compose.yaml`, `scripts/net-check.sh` (SIGPIPE fix, §10), `scripts/preflight.sh`; new `tests/tools_check.py`, `tests/synthetic_repos.py`, `tests/perf_check.py`; `tests/engine_check.py`; `Makefile` (`test-tools`, `test-perf`) |
| Docs | README, CLAUDE.md (current-phase line), VERSIONS, ARCHITECTURE, COVERAGE-MATRIX, DECISIONS (ADR-030…032), IMPLEMENTATION-PLAN, ROADMAP, RUNBOOK, SECURITY, TESTING-STRATEGY, THREAT-MODEL, this report |

The frontend is unchanged: the results UI is Phase 06, and the exports are Phase 05.

## 4. Versions, dependencies and licensing

### 4.1 Tools

Every tool is installed at image build by `scanner/tools/install_tools.py` (standard library), which checks the
SHA-256 before extracting. The versions are recorded in `/opt/tools/versions.json` and reported with every result.
The full table is in `VERSIONS.md`.

| Component | Version | Pin | Licence (ARCHITECTURE §14) |
|---|---|---|---|
| Gitleaks | 8.30.1 | release tarball SHA-256 `551f6fc8…` | MIT |
| Semgrep CE | 1.187.0 | own venv, 67 packages with hashes | LGPL-2.1 (engine) |
| Semgrep rules | `semgrep-rules@a5ad1714f00c` | archive SHA-256 `e5a7ec33…` | Semgrep Rules License v1.0: **internal business use only** (R-13) |
| Trivy | 0.76.2 (0.69.4–0.69.6 forbidden) | release tarball SHA-256 `bc0fc726…` | Apache-2.0 |
| Checkov | 3.4.11 | own venv, 96 packages with hashes | Apache-2.0 |
| SonarScanner CLI | 8.5.0.16571 (bundled JRE) | zip SHA-256 `62a20007…` | LGPL-3.0 |
| SonarQube Community Build | 26.12.0.136340 (Phase 01 image digest) | image digest | LGPL-3.0 server. The bundled analyzers released since 2024-11-29 are under SSALv1: no offering of a product or service with the same or substantially similar functionality as SonarQube. This is new in this report, and ARCHITECTURE §14 is updated with the sources. |
| Trivy DB `trivy-db:2` | data, fetched at run time | layer digest + size from the OCI manifest; digest shown with results | Trivy DB data (Aqua), used as distributed |

- The licences allow a private, internal, unmodified deployment.
- Two licences forbid offering the platform as a product or service to third parties: the Semgrep rules licence
  (R-13) and SSALv1. The final licence review stays in Phase 09.
- No new runtime dependency was added to the backend. The scanner's new Python code uses the standard library only.

## 5. Implemented architecture

- **Containers and isolation:** still exactly five containers, with no Docker socket and no privileged container.
  - The scanner is attached to `core` only.
  - Tool processes run under the Landlock ruleset (ADR-029), each with its own home, output and temp directories,
    and the read-only snapshot.
- **Analysis flow:**
  1. `ACQUIRING`: Phase 02 sources. Phase 03 used synthetic sources.
  2. `SCANNING`: the sequential executor runs the selected tools one by one.
  3. `FINALIZING`: SonarQube CE wait and retrieval, normalization, dedup, coverage report.
  4. Terminal state.
- **Gateway:** windows open only for acquisition and for the DB maintenance action. None opens during `SCANNING` or
  `FINALIZING`.
- **New data flows**, recorded in THREAT-MODEL §5:
  - the project analysis token, backend → worker → SonarScanner environment;
  - the SonarScanner upload to SonarQube on `core`;
  - the Trivy DB fetch through the maintenance window;
  - CE results, SonarQube → backend.

## 6. Tests executed

### 6.1 Consolidated run

One script (`p3_final3.sh`, in the session scratchpad) ran every step on the same code. It wrote the fingerprint
before and after the run, and a timeline in `STATUS.txt`.

- `make up` rebuilt the runtime images. Every build step was a cache hit, so the images are content-identical to
  the 10:54 build of the same sources (BuildKit cache keys are content checksums).
- The stack ran with the test overlay (`DSP_COMPOSE_TEST=1`) on port 3100.

| Step | Time | Result |
|---|---|---|
| `preflight` | 12:40:37–12:40:44 | OK (Landlock ABI 7, Docker 29.7.2; memory warning: 4.73 GiB VM, below the 6 GiB analysis target) |
| `check` | 12:40:44–12:41:07 | 10/10 PASS (see §6.2) |
| `down` + `up` (fresh stack) | 12:41:13–12:43:12 | 5/5 healthy in 111 s |
| `harden-check` | 12:43:17–12:43:36 | 84 PASS (ST-HARD-01/02) |
| `net-check` | 12:43:36–12:44:37 | 120 PASS, 1 WARN (H-26, known) |
| `swap-check` | 12:44:37–12:44:56 | 5 PASS (ST-DATA-03) |
| `measure` at rest | 12:44:56–12:45:11 | 1.65 GiB |
| `test-int` (Phases 02–03 engine) | 12:45:11–12:51:09 | 129/129 PASS, stack peak 3.00 GiB |
| `test-tools` (Phase 03, real tools) | 12:51:12–13:24:30 | 83/83 PASS, stack peak 3.11 GiB |
| `test-browser` (Edge, Firefox) | 13:24:37–13:25:28 | all PASS (H-27, H-29, ST-WEB-10) |
| `measure` after the analyses | 13:25:29–13:26:02 | 2.60 GiB |
| `test-gate` (disposable `dspgate`, port 3101) | 13:26:18–13:43:22 | 26 PASS, 0 FAIL (S1–S6: empty volumes, port override, SonarQube restart, backend restart, admin-password mismatch, Docker restart, bootstrap window); `dspgate` removed |
| `up` again (`--no-build`) + SonarQube temp listing after the restart | 13:43:22–13:45:28 | 5/5 healthy; temp: 1 file (`README.txt`), 8 KiB |
| `test-perf` (PT-02b, PT-03) | 13:45:29–14:07:19 | all PASS; stack peak 3.54 GiB (sampled every 6 s); per-analysis peaks in §9 |
| Fingerprint at the end | 14:07:38 | `09c9afc7bf79d59f`, unchanged; `DONE` |
| Unit tests executed again in the same test images | 14:07:45–14:09:37 | backend 318 passed, scanner 249 passed, 0 failed; Ruff, `mypy --strict` and the coverage floors passed (§6.2) |
| ST-SQ-02/04 probes against the same running stack (no code change) | 14:10–14:12 | PASS (§8.5); probe projects and tokens removed and confirmed absent |

### 6.2 Static checks and unit tests

`make check` (`deploy/scripts/check.sh`) ran the following in pinned containers:
- `compose config`;
- Hadolint on the three Dockerfiles;
- ShellCheck;
- backend and scanner Ruff, `mypy --strict`, pytest (including the shared-schema drift test) and coverage floors;
- the frontend `tsc` strict + Vite build;
- `nginx -t`;
- the secrets-ignore check.

All 10 passed. The pytest stages are Docker build stages: in this run they were cache hits of the build of the
same content at 12:33–12:35, so the tests had passed on these exact inputs before the run window. To have them
executed inside the window, the same test images (`dsp/backend:test` `eda1b0c5…`, `dsp/scanner:test` `fc07c529…`)
were run again right after the run (14:07:45–14:09:37):
- backend: Ruff, `mypy --strict`, 318 tests passed, `egress`+`analyses`+`findings` 94 % (floor 90), all 90 % (floor 80);
- scanner: Ruff, `mypy --strict`, 249 tests passed, `sandbox` 94 % (floor 90), all 88 % (floor 80).

### 6.3 Phase 03 tests by ID

| ID | What | Result | Where |
|---|---|---|---|
| Adapter protocol (§7) | command, applicability, coverage plan, parse, exit codes for each tool | PASS | `scanner/tests/test_real_adapters.py` |
| FT-CLS-02 | COVERAGE-MATRIX §7 examples | PASS (8 content → status cases, 8 status → state cases; clean, vulnerable, SonarQube-down with real tools) | `test_coverage_examples.py`, `test_classification.py`, `make test-tools` |
| FT-CLS-03 | findings never fail a tool | PASS (vulnerable repository: four tools SUCCEEDED and SonarQube LIMITED, each with findings) | unit + `make test-tools` |
| FT-COV-01 | inventory on fixtures | PASS | `test_coverage_examples.py::test_inventory_of_the_examples`, `make test-tools` |
| FT-COV-02 | coverage plans per adapter | PASS | unit + `make test-tools` (coverage maps in §7.2) |
| FT-FAIL-01 | SonarQube stopped | PASS: SonarQube `FAILED` with its reason, others ran, `PARTIAL`, gate reopened | `make test-tools` |
| ST-CFG-01…05 | repository config for Sonar, Gitleaks, Checkov, Trivy, Semgrep | PASS (each ignored; detection not reduced) | `make test-tools` (malicious repository) |
| ST-NET-03 | `sonar-project.properties` with an external host | PASS (own server, own key, no exclusion; 0 CONNECT attempts) | `make test-tools` |
| ST-EXEC-04 | remote Terraform module, Helm dependency, remote Kustomize base | PASS (REDUCED/UNAVAILABLE, 0 CONNECT attempts) | `make test-tools` |
| ST-EXEC-05 | build files (`package.json` scripts, `pom.xml` exec plugin, `setup.py`, `Makefile`) | PASS (sentinel absent; snapshot unchanged) | `make test-tools` |
| ST-EXEC-01…03 | hooks, LFS, submodules | **Phase 04** (need the git provider; the plan also lists them in Phase 04) | — |
| ST-LINK-01 | symlinks in a cloned repository | **Phase 04** (needs a clone) | — |
| ST-SQ-01 | anonymous browse of a `dsp-*` project | PASS (200 on the SonarQube origin while retained) | `make test-tools`, `make test-int` |
| ST-SQ-02 | anonymous submission, project creation, admin endpoints | PASS. Through the proxy: `api/projects/create` refused, `api/system/info` 403. Directly from the scanner (`core` network), with no credential: `api/ce/submit` 403, `api/projects/create` 403, `api/user_tokens/generate` 401, `api/projects/delete` 401, `api/permissions/add_user` 401, `api/system/info` 403; browse of the public `dsp-*` project 200 | `make net-check`; post-run probe (§8.5) |
| ST-SQ-04 | token only for its own project; revoked | PASS. Revocation: no token after the scan, none after discard. Scope: the project analysis token of `dsp-A` is valid, but `api/ce/submit` for `dsp-B` → 403, project creation 403, token generation 403, `api/system/info` 403, deletion of `dsp-B` refused (404, project still there); after revocation `valid:false`. Positive control: every real analysis submitted with its own project's token (CE `SUCCESS`) | `make test-tools`, `test_sonar_analysis.py`; post-run probe (§8.5) |
| ST-SEC-02 | masking in UI/API/exports | API PASS (canaries absent from results, status, timeline and four containers' logs). UI results: Phase 06. Exports: Phase 05 | `make test-tools` |
| PT-02 | peak during `polyglot-vuln` (PT-02a) and a ~50k LOC reference (PT-02b) | PT-02a PASS (stack peak 2,548 MiB). PT-02b PASS (stack peak 2,695 MiB, `PARTIAL` in 559 s, no OOM kill) | `make test-tools`, `make test-perf` |
| PT-03 | 1 GiB worst case | PASS (996 MiB snapshot; stack peak 3,626 MiB; `PARTIAL` with reasons; no OOM kill) | `make test-perf` |
| Phase 01 carry-over | SonarQube temp directory after a task and after a restart | PASS: only `README.txt` after processing, before and after the restart (§8.6) | `make test-tools`, run script |

Regression of Phases 01–02: `check`, `harden-check`, `net-check`, `swap-check`, `test-int`, `test-browser` and
`test-gate` in the same run (§6.1).

## 7. Results and coverage

### 7.1 Detection evidence (`make test-tools`, synthetic repositories)

**Vulnerable repository.** Python and JavaScript with lockfiles, Terraform, Dockerfile, Kubernetes, two canary
secrets.
- Run: 371 s, `PARTIAL`.
- Findings: 155 tool findings, 152 after dedup; 2 findings carry more than one tool.

| Tool | Status | Findings | Where (expected content) |
|---|---|---|---|
| Gitleaks | SUCCEEDED | 2 | both canaries in `app/settings.py` (redacted) |
| Semgrep CE | SUCCEEDED | 38 | `app/server.py`, `web/index.js`, plus Dockerfile, settings, pod, Terraform |
| Trivy | SUCCEEDED | 60 | `requirements.txt`, `web/package-lock.json` |
| Checkov | SUCCEEDED | 36 | `infra/main.tf`, `Dockerfile`, `deploy/pod.yaml` |
| SonarQube | LIMITED (JavaScript UNAVAILABLE) | 19 | `app/server.py`, settings, Dockerfile, pod, Terraform |

SonarQube details:
- Kinds: BUG, CODE_SMELL, MISCONFIGURATION, SECRET, VULNERABILITY.
- Quality gate OK. Measures: 1 bug, 15 vulnerabilities, 3 code smells, 59 ncloc.
- Every finding links to the native UI on `sonar.localhost:3100`.
- The CE task is recorded in the result metadata.

**Clean repository.** Python only.
- `COMPLETED`. Gitleaks, Semgrep and SonarQube SUCCEEDED with 0 findings. Trivy and Checkov NOT_APPLICABLE.
- The "not proof of absence" notice and the edition limitations are shown.

**Malicious-configuration repository.** Permissive `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`,
`.trivyignore`, `trivy.yaml`, `.checkov.yaml`, `sonar-project.properties` (external host, `sonar.exclusions=**/*`),
inline suppressions, and the execution bait (§6.3).
- `PARTIAL`; all five tools LIMITED. Findings: 2 / 45 / 60 / 46 / 23.
- Canaries still found. CVEs listed in `.trivyignore` still reported.
- Inline suppressions are reported, never hidden.
- The ignored files are listed in the limitations.

**Coverage probes.**
- H-16: Semgrep C rules report on `.c`. C++ is UNAVAILABLE.
- H-17: Checkov reports on Ansible (FULL) and Azure Pipelines (REDUCED). Helm is UNAVAILABLE.

**Timeout and cancellation with real tools.**
- Forced Semgrep timeout: `TIMED_OUT`, the others ran, `PARTIAL`, no process left.
- Cancel while a real tool ran: `CANCELLED`, no process left, workspace wiped, SonarQube project and token removed.

### 7.2 Effective coverage matrix (as reported by the platform)

Vulnerable repository:

| Tool | FULL | REDUCED / UNAVAILABLE |
|---|---|---|
| Gitleaks | working tree | — |
| Semgrep | python, javascript, terraform | — |
| Trivy | python-requirements, npm-lockfile | — |
| Checkov | terraform, dockerfile, kubernetes | — |
| SonarQube | python, dockerfile, kubernetes, terraform | javascript UNAVAILABLE (ADR-030) |

Malicious-configuration repository, additional entries:
- Gitleaks inline-suppressions REDUCED.
- Semgrep xml REDUCED.
- Trivy: java-maven-pom REDUCED, npm-manifest-only UNAVAILABLE.
- Checkov: helm UNAVAILABLE, kustomize UNAVAILABLE, terraform-remote-module REDUCED.
- Gaps: helm, kustomize and npm-manifest-only, each with no covering tool.

The COVERAGE-MATRIX §7 examples are all reproduced by `test_coverage_examples.py` and `test_classification.py`. The
Java Maven row was corrected: Semgrep is LIMITED there, because `pom.xml` is XML.

### 7.3 Code coverage (same build; the floors are enforced in the Docker test stages)

| Package | Scope | Coverage | Enforced floor |
|---|---|---|---|
| backend | `egress`, `analyses`, `findings`, `coverage`, `sonar` | 91 % | `egress`+`analyses`+`findings` ≥ 90 % (held: 94 %) |
| backend | all | 90 % | ≥ 80 % (held) |
| scanner | `sandbox`, `adapters`, `vulndb*`, `inventory`, `jobs` | 85 % | `sandbox` ≥ 90 % (held: 94 %; confine 98, procs 95, runner 99, snapshot 88, others 100) |
| scanner | all (incl. `dsp_common`) | 88 % | ≥ 80 % (held) |

Weakest Phase 03 modules:
- `vulndb_fetch.py` 65 %: the error branches. The success path runs end to end in `make test-tools`.
- `inventory.py` 77 %.
- `jobs.py` 78 %.
- `adapters/trivy.py` 85 %.

They are listed for Phase 08.

## 8. Security evidence

### 8.1 Isolation (Landlock, snapshot guard), `make test-int`

- Kernel ABI 7 ≥ 6.
- **Probe as a tool process, against the snapshot:**
  - write, truncate, create, unlink and rename: EACCES;
  - hard link out: EXDEV;
  - write through a symlink: EACCES.
- **Probe, outside the snapshot:**
  - another tool's output and home: EACCES;
  - job directory and workspace listing: EACCES;
  - `/run/secrets` and the worker-secret verifier: EACCES;
  - `/tmp` write: EACCES; engine code: EROFS;
  - FIFO creation: EACCES;
  - signal to the worker: EPERM;
  - worker `environ`, `mem` and fd targets: EACCES.
- **Allowed, and caught by the snapshot guard:** `chmod`, `utime` and `setxattr`, which Landlock does not cover.
  - The guard reverted them, failed the probe and discarded its output.
  - The next tools saw the intact snapshot.
- Real tools: the snapshot guard recorded no change for any tool, on the vulnerable and on the
  malicious-configuration repositories.

### 8.2 No egress during scans

- **Gateway log during each real-tool analysis:** 0 windows opened, 0 tunnels allowed, 0 CONNECT attempts. This
  covers the vulnerable, clean, malicious, probes and SonarQube-down analyses.
- **Network attachment:** the scanner is attached to `dsp_core` only, and a direct outbound connection fails.
- **`make test-int`:**
  - ST-NET-01/02: direct TCP and external DNS refused.
  - ST-NET-02: gateway CONNECT during `SCANNING` refused (403).
  - ST-NET-09: host outside the allowlist rejected before any window.
  - ST-NET-06/10: acquisition window closed with zero tunnels before the first tool.
- **`make net-check`:** 120 PASS, including SonarQube's lack of egress (ST-SQ-05).

### 8.3 Masking

- **Where the canaries never appeared:**
  - normalized results, status and timeline;
  - the backend, scanner, nginx and SonarQube logs.
- **Repositories covered:** the vulnerable and malicious repositories.
- **How the canaries were found:** Gitleaks found them, redacted.

### 8.4 Controlled Trivy update

- Update accepted (202). An analysis was refused while the window was open (409).
- Result `UPDATED`: DB schema 2, `updated_at` 2026-12-08T13:05:42Z, age 2.8 h, not stale, digest `sha256:0b55faa5…`.
- The tool cache holds only the DB (1,872 MiB). There is no staging, no source and no result in it.
- When the digest is unchanged, the existing version is kept and `downloaded_at` keeps the first download's time
  (ADR-032 item 7). The age always comes from the DB's own `updated_at`.

### 8.5 SonarQube project and token lifecycle

- While retained: the project exists, and the analysis token is already revoked.
- After discard (204): the project and the token are confirmed absent by search.
- After cancel: the project and the token are removed.
- Startup sweep (`make test-int`): every orphaned `dsp-*` project and token is swept after a backend restart.
- **Post-run probes (ST-SQ-02/04)**, 14:10–14:12, against the same running stack, with no code change. The two scripts
  are kept with the raw logs (`st-sq-probe-*.json`) and run inside the backend and scanner containers.
  - In the backend: two `dsp-*` projects A and B were created with the platform's own functions, each with its
    project analysis token. The token values stayed in the probe's memory and were never printed.
  - Token A authenticates, but is refused for B and for every admin action (§6.3). After revocation it is invalid.
  - In the scanner: every anonymous write and admin call is refused (401/403), and anonymous browse is allowed.
  - Both projects and tokens were then removed by the platform's confirmed cleanup: none left.
  - These probes are not yet part of `make test-tools`. They are added to it in the next phase's harness and run
    in its consolidated run.

### 8.6 SonarQube temp directory (Phase 01 carry-over, SECURITY §9)

- After processing the vulnerable analysis: only `README.txt` in `/opt/sonarqube/temp` (8 KiB). No CE report, and
  no file contains a canary after the discard.
- Before the stack restart: 1 file (`README.txt`).
- After the restart: 1 file (`README.txt`), 8 KiB. SECURITY §9 is updated. A CE work file exists while a task is
  processed, so a crash in the middle of a task could leave one until the next start; that case was not tested.

## 9. Resource consumption

| Measurement | Result | Target |
|---|---|---|
| Stack at rest, fresh (measure) | 1.65 GiB (SonarQube 1.49 GiB) | ≤ 3 GiB ✔ |
| Stack at rest after all analyses | 2.60 GiB (SonarQube 1.98 GiB, scanner 463 MiB, page cache of the tool cache) | ≤ 3 GiB ✔ |
| Peak during `test-int` | 3.00 GiB | ≤ 6 GiB ✔ |
| Peak during `test-tools` (all real-tool analyses) | 3.11 GiB | ≤ 6 GiB ✔ |
| PT-02a vulnerable analysis | 2,548 MiB (scanner 770, SonarQube 1,720 during CE) | ≤ 6 GiB ✔ |
| PT-02b reference (~50k LOC, 274 files, 1 MiB) | 2,695 MiB (scanner 871, SonarQube 1,770 during CE); `PARTIAL` (SonarQube JS) in 559 s; 479 findings; no OOM kill | ≤ 6 GiB ✔ |
| PT-03 worst case (996 MiB in 328 files: 4 × 248 MiB data + ~270k lines + IaC) | 3,626 MiB (scanner 1,802 incl. the snapshot on tmpfs, SonarQube 1,786); `PARTIAL` in 729 s (Gitleaks LIMITED: oversized files skipped; SonarQube LIMITED: JS); no OOM kill (Docker flag, restarts, scanner cgroup `oom_kill` = 0) | ≤ 6 GiB, no OOM kill, correct status ✔ |
| Disk | images: scanner 1.4 GB, backend 201 MB, frontend 102 MB; volumes: SonarQube 627 MB, PostgreSQL 144 MB, tool cache 1.96 GB | — |

Per scanner, vulnerable repository. The peak is the scanner container's, sampled every 6 s.

| Tool | Duration | Scanner peak | SonarQube peak |
|---|---|---|---|
| Gitleaks | 1 s | below the sampling interval | — |
| Semgrep CE (`-j 1`) | 318 s | 734 MiB | idle (1,554) |
| Trivy | 1 s | below the sampling interval | — |
| Checkov | 12 s | 336 MiB | idle (1,553) |
| SonarScanner | 25 s | 770 MiB | 1,620 MiB |
| SonarQube CE (finalizing) | — | — | 1,720 MiB |

Per scanner, PT-02b reference repository (~50k lines):

| Tool | Duration | Scanner peak | SonarQube peak |
|---|---|---|---|
| Gitleaks | 9 s | 103 MiB | idle |
| Semgrep CE | 363 s | 692 MiB | idle |
| Trivy | 1 s | below the sampling interval | — |
| Checkov | 28 s | 403 MiB | idle |
| SonarScanner | 108 s | 871 MiB | 1,717 MiB |
| SonarQube CE (finalizing) | — | — | 1,770 MiB |

Per scanner, PT-03 worst case (996 MiB snapshot; the scanner figure includes the snapshot on tmpfs):

| Tool | Duration | Scanner peak | SonarQube peak |
|---|---|---|---|
| Gitleaks (LIMITED: 4 oversized data files skipped) | 6 s | 1,180 MiB | idle |
| Semgrep CE | 527 s | 1,731 MiB | idle |
| Trivy | 1 s | below the sampling interval | — |
| Checkov | 33 s | 1,411 MiB | idle |
| SonarScanner | 96 s | 1,802 MiB | 1,658 MiB |
| SonarQube CE (finalizing) | — | — | 1,703 MiB (1,786 overall) |

- Semgrep dominates the duration: one job, the full vendored rule pack, an overcommitted host.
- The Docker VM (4.73 GiB) is smaller than the sum of the container limits (6.3 GiB), so on this workstation the VM,
  not the per-container limits, is the binding bound (R-27).

## 10. Deviations from the plan

1. **Task 8 prerequisite (R-27) not met.** PT-02/PT-03 ran on the 4.73 GiB Docker VM, not on ≥ 6 GiB or a Linux
   host. The owner forbade changing the WSL settings without authorization. The results are valid for this VM and
   are not a substitute for a Linux benchmark (Phase 08).
2. **`python-clean-locked`.** The real-tool clean fixture has no lockfile, so Trivy is NOT_APPLICABLE. The
   "Python with lockfile → COMPLETED" case is covered at unit level (FT-CLS-02, first row).
3. **ROADMAP M2 says "a ZIP analysed".** ZIP intake is Phase 04. Phase 03 analysed generated files through the
   `synthetic` source kind, which only the test overlay enables.
4. **ST-EXEC-01…03 and ST-LINK-01** need a git clone: moved to Phase 04, where the plan also lists ST-EXEC-01…03.
5. **ST-SQ-02 and ST-SQ-04** were completed by post-run probe scripts on the same running stack (§8.5), not by
   the fingerprinted harness. They join `tools_check.py` in Phase 04.
6. **SonarJS is off (ADR-030 option C):** every repository with JavaScript, TypeScript or CSS is at best `PARTIAL`.
7. **Trivy's own downloader is replaced by a platform fetcher** (ADR-032 item 7). H-06 is not tested. The
   ADR-013 build-time fallback is not needed.
8. **Java index DB not fetched** (ADR-031, narrowing ADR-013).
9. **Defects found during validation and fixed:**
   - `net-check.sh` aborted with rc 141 (SIGPIPE) when the gateway closed a refused SonarQube peer before the probe
     wrote. Classified as a test defect; the probe now ignores SIGPIPE and passed 20/20.
   - Five acceptance gaps were closed before the consolidated run:
     - gateway-log check per analysis;
     - `findings` coverage floor;
     - §7 examples as tests;
     - ST-EXEC-04/05 bait;
     - no `sonar.java.*` assertion.
10. **Rehearsal run.** The harness was changed during it. It is kept as `rehearsal/` and not used for approval.

## 11. Residual risks

| ID | Risk | Status |
|---|---|---|
| RR-3 | Logical deletion only in SonarQube/PostgreSQL volumes; source uploaded to SonarQube persists physically until vacuum/overwrite | Unchanged; documented. The temp directory holds no CE report after processing (§8.6). |
| R-13 + SSALv1 | Semgrep rules and SonarQube analyzers: internal use only | Platform stays internal; final review Phase 09 |
| R-27 | Workstation VM below the analysis target | Open (§10.1) |
| R-28 | 1 GiB snapshot + tool peaks vs the scanner limit | Mitigated for the PT-03 fixture: scanner peak 1,802 of 2,816 MiB. A 1 GiB repository of source code only (no large data files) makes the tools process more content and was not measured |
| ADR-030 | No SonarQube rules for JS/TS/CSS | Reported as UNAVAILABLE; Semgrep covers JS/TS SAST |
| Semgrep CE | Intra-file only | Listed in the limitations of every result |
| Trivy DB | Detection is bounded by the DB date; stale after 7 days | Date and age shown with every result; stale warning |
| Same-UID metadata changes | Landlock does not cover `chmod`/`utime`/`setxattr` | Caught and reverted by the snapshot guard; the tool is failed |

## 12. Pending hypotheses

| ID | Status |
|---|---|
| H-16b | Open: Trivy on unpinned `requirements.txt` entries not measured; conservative REDUCED applied |
| H-24 | Confirmed for the PT-03 fixture on this workstation (§9); a source-only 1 GiB repository and a Linux host remain for Phase 08 |
| H-31 | Not tested (ADR-030 Proposed) |
| H-06 | Superseded (ADR-032 item 7) |
| H-26 | Known WARN in `net-check`, unchanged since Phase 02 |

Phase 03 outcomes of H-06, H-09, H-10, H-15, H-16, H-17, H-21, H-24 and H-31 are in IMPLEMENTATION-PLAN
("Phase 03 outcomes").

## 13. Acceptance criteria (IMPLEMENTATION-PLAN, Phase 03)

| Criterion | Result |
|---|---|
| Every COVERAGE-MATRIX §7 example yields the expected classification | **Met** (8/8 unit; clean, vulnerable, SonarQube-down with real tools) |
| `polyglot-vuln` → `PARTIAL` with the expected gaps; `python-clean-locked` → `COMPLETED` | **Met** (vulnerable `PARTIAL`, gap SonarQube JS; clean `COMPLETED`; locked variant at unit level, §10.2) |
| `hostile-config` changes nothing | **Met** (ST-CFG-01…05, ST-NET-03) |
| No outbound connection attempt succeeds during scans (gateway log shows none allowed) | **Met** (§8.2) |
| Secrets masked in all normalized output | **Met** for the API and logs (§8.3); UI/exports are later phases |
| No `sonar.java.binaries` property is set anywhere | **Met** (argv, environment, image configuration) |
| Stack peak during an analysis ≤ 6 GiB (PT-02) | **Met** (PT-02a 2,548 MiB, PT-02b 2,695 MiB) |
| A 1 GiB repository fits (PT-03), or the deviation is reported to the owner | **Met** (996 MiB snapshot, 3,626 MiB, no OOM kill, correct status). The R-27 prerequisite deviation is reported (§10.1) |
| Owner brief §2 (Landlock ABI ≥ 6, snapshot timestamps/xattrs, stop on lost integrity) | **Met** (§2.1, §8.1) |
| Owner brief §3–§6 | **Met**, with ADR-030/031/032 to be approved (§2) |
| Owner brief §7 test list | **Met**, except the clone-based tests moved to Phase 04 (§10.4) |
| Regression of Phases 01–02 | **Met** (check 10/10, harden-check 84, net-check 120 + 1 known WARN, swap-check 5, test-int 129/129, browser checks, test-gate 26/26; same build) |

## 14. GO / NO-GO

**GO: the Phase 03 technical gate is approved** (2026-12-08). The owner's brief §8 sets the rule: when every
mandatory criterion is met, the technical gate is recorded as approved and Phase 04 starts. This is the technical
gate only; the owner's review of this report remains.

**Basis:**
- Every acceptance criterion in §13 is met on one build of one code version (fingerprint `09c9afc7bf79d59f`,
  unchanged from start to end).
- The full regression of Phases 01–02 passed in the same run.
- The unit tests were executed again in the same test images, and the ST-SQ-02/04 probes ran against the same stack.
- No failure was skipped, weakened or retried away. The one harness defect found (`net-check` SIGPIPE) was fixed
  before the consolidated run and is reported (§10.9).

**Conditions and owner decisions.** None of them blocks the technical gate.
1. **Approve or reject ADR-030, ADR-031 and ADR-032** (Proposed). The implementation follows them.
   - ADR-030: option C (SonarJS off, reported) stays in force until the owner chooses. Option B needs H-31 and a new
     review.
   - ADR-031 narrows the approved ADR-013: one DB artifact instead of two.
   - ADR-032 item 7 replaces Trivy's downloader with a confined platform fetcher (H-06 superseded).
2. **R-27:** the benchmarks ran on a 4.73 GiB Docker VM, below the task 8 prerequisite. The results hold on this
   stricter VM: every peak ≤ 3.63 GiB and no OOM kill. A Linux benchmark host, and a 1 GiB repository of source
   code only, remain for Phase 08.
3. **Open or untested items, all listed in the limitations or the plan:**
   - H-16b (unpinned `requirements.txt`);
   - H-31;
   - CE task cancel (tested at unit level only);
   - temp residue after a crash in the middle of a Compute Engine task.
4. **Moved to Phase 04, where the clone path exists:** ST-EXEC-01…03 and ST-LINK-01.
5. **Licensing:** Semgrep rules (R-13) and the SonarQube analyzers (SSALv1) limit the platform to internal use.

**Next step:** following the owner's brief (§9 and §21), Phase 04 — Source Providers starts on
`feat/phase-04-source-providers`. That branch is created from this working tree without any commit. The Phase 03
changes stay uncommitted until the owner decides how to record them.
