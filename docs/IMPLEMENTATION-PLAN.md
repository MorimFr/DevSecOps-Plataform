# Implementation Plan

> Status: **Phase 05 revision (2026-12-08)**; current phase 05 — Reporting Engine (in progress, branch
> `feat/phase-05-reporting-engine`). Phase 04 approved by the owner (PR #1 merged 2026-12-08; ADR-030 option C,
> ADR-031…033 approved, RR-9 accepted). Phase 06 starts only after the Phase 05 gate and merge. For every phase: objectives, dependencies, tasks,
> deliverables, tests and measurable acceptance criteria. **No phase starts without explicit human approval of the
> previous gate.** Test IDs refer to [TESTING-STRATEGY.md](TESTING-STRATEGY.md).

## 0. Repository layout (target)

```
/
├── README.md, CLAUDE.md, Makefile, VERSIONS.md
├── docs/                      # documentation (+ reviews/)
├── deploy/
│   ├── compose.yaml           # five services, networks, tmpfs, limits; 127.0.0.1:3000
│   ├── compose.remote.yaml    # SSH-tunnel guard for VPS/Azure
│   ├── compose.test.yaml      # test profile: local git server, test resolver, fixtures
│   ├── nginx/  sonarqube/  secrets/ (git-ignored)  scripts/ (bootstrap, preflight, reset, update-db, harden-check)
├── frontend/   backend/   scanner/
├── shared/schemas/            # finding, report, worker API, coverage
└── tests/fixtures/
```

## Hypotheses register

Items that official documentation does not confirm, or that depend on the environment. Each one must be proven, or its
fallback applied, in the phase shown. **No control that depends on a hypothesis is considered validated until the
hypothesis is resolved.**

| ID | Hypothesis | Phase | Fallback if false |
|---|---|---|---|
| H-01 | The documented `sonar.web.context=/sonarqube` behaves correctly behind the nginx proxy (UI, API, assets, redirects) | 01 | Approved fallback: UI on `127.0.0.1:3001` (P-03) |
| H-03 | `memswap_limit == mem_limit` prevents tmpfs/anonymous pages of the container from being swapped (Linux and Docker Desktop/WSL2) | 01 | Recommend host/WSL `swap=0`. Residual risk extended. |
| H-04 | Internal-only networks give no route and no external DNS on Docker Desktop/WSL2 (confirmed for Engine ≥ 26 in the docs) | 01 | Block the unsupported runtime version in preflight |
| H-05 | git clones through the CONNECT gateway via `http.proxy` | 02 | Investigate git/curl proxy settings. Otherwise ADR revision. |
| H-06 | Trivy DB download honours `HTTPS_PROXY` | 03 | Refresh the DB at image build time |
| H-07 | Persistent `vm.max_map_count=524288` on WSL2/Docker Desktop (method to document) | 01 | Per-boot script with a preflight warning |
| H-08 | Read-only root filesystem for the sonarqube and postgres images | 01 | Documented exception with writable tmpfs paths |
| H-09 | Web API on the pinned CB version: create a public project, generate/revoke a project analysis token, query CE tasks, cancel, delete a project, query issues/hotspots/measures | 03 | Equivalent endpoints from the instance's Web API reference |
| H-10 | SonarScanner CLI `-D` overrides take precedence over a repository's `sonar-project.properties`, and `project.settings` stops it from being read | 03 | Remove or rename the file in the read-only snapshot copy before the scan |
| H-11 | Git clone from Azure DevOps with an Entra bearer token (`http.extraHeader`) | 04 | PAT for the clone, Entra for browsing |
| H-12 | `499b84ac-…/.default` yields a token carrying only the registered `vso.profile` + `vso.code` | 04 | Request explicit scopes |
| H-13 | GitHub accepts an `http://127.0.0.1:3000/...` callback for GitHub Apps | 04 | `http://localhost:3000` with the canonical UI host switched (documented) |
| H-14 | Effect of the ADO policy "Third-party application access via OAuth" on Entra apps, and current PAT restrictions | 04 | Document both outcomes |
| H-15 | Exact flags: Gitleaks `--redact` and exit-code option; Checkov `--soft-fail` and external-module flag; Semgrep version-check flag | 03 | Exit-code mapping in the adapter |
| H-16 | Semgrep CE language maturity versus the Semgrep Code list, and the vendored rule pack's coverage | 03 | Adjust COVERAGE-MATRIX |
| H-16b | Trivy behaviour for unpinned `requirements.txt` entries | 03 | Mark REDUCED conservatively |
| H-17 | SonarQube Kubernetes/Helm analysis without a renderer, and Ansible support in CB | 03 | Mark UNAVAILABLE |
| H-18 | Windows-path bind mounts readable by the non-root scanner UID, with acceptable performance | 04 | Documentation, size guidance |
| H-20 | arm64 availability of all images and tools | 08 | amd64 only |
| H-21 | No tool hangs beyond its timeout when egress is blocked | 03 | Tighter timeouts, flags |
| H-22 | Docker logging driver behaviour (`local`, rotation) on all targets | 01 | json-file with rotation |
| H-23 | Tool processes cannot read the scanner worker's shared secret (separate UID, or a secret read at start and unmounted/unreadable) | 01/02 | Pass the secret through the environment of the worker only, with a process-separation design review |
| H-24 | With a 1 GiB snapshot in tmpfs, the tool peaks fit the scanner memory limit and the stack peak stays ≤ 6 GiB | 03 | Owner decision: lower repository cap or higher scanner limit |
| H-25 | SonarQube runs stably within 2.5 GiB with tuned heaps, and the whole stack idles at ≤ 3 GiB | 01 | Re-tune heaps. Report the deviation to the owner. |
| H-26 | On native Linux Engine, a non-internal bridge with `enable_ip_masquerade=false` gives the frontend no outbound connectivity while the published port keeps working (ADR-025) | 01 (Linux host) / 08 | Host firewall rule (DOCKER-USER) documented in the RUNBOOK, or accept the configuration-level control |
| H-27 | *(Revised with ADR-028 option C.)* Browsers keep the SonarQube origin (`sonar.localhost:<port>`) separate from the platform origin: no shared cookies or `localStorage`, no readable cross-origin `fetch` either way, SonarQube not frameable, COOP severs openers; and the SonarQube UI stays fully usable under the added CSP | 02 / 06 | ADR-028 option B (second loopback port) |
| H-28 | A container with `cap_drop: ALL` cannot obtain a TCP connection to another container under a third container's source address, so the peer address is a sound identity (ADR-027) | 02 / 07 | Mutual authentication per listener (bearer secret per caller) |
| H-29 | `*.localhost` host names resolve to loopback in the operator's browsers without host configuration (RFC 6761), including through the SSH tunnel (ADR-028 option C) | before 03 | ADR-028 option B (second loopback port) |
| H-30 | Every supported host kernel offers Landlock ABI ≥ 6 (filesystem incl. truncate, TCP rules, signal and abstract-socket scopes) to the scanner container under the default seccomp profile (ADR-029) | 02 (Docker Desktop) / 08 (native Linux, VPS, Azure) | Below ABI 6 the platform refuses every analysis (fail closed: worker `503 SANDBOX_UNAVAILABLE`, preflight blocks; ADR-029 amendment, Phase 03) |
| H-31 | The pinned SonarJS plugin (14.6.0.46571) uses an already running bridge when `SONARJS_EXISTING_NODE_PROCESS_PORT` is set, and never starts or binds its own Node.js process (ADR-030 option B) | not pursued (ADR-030 approved as option C, 2026-12-08) | Option C stays: JavaScript/TypeScript/CSS `UNAVAILABLE` for SonarQube, reported |
| H-32 | The GitHub-hosted `ubuntu-24.04` runners (kernel 7.0 azure, per the runner-images readme) offer Landlock ABI ≥ 6 to an unprivileged container, cgroup v2 swap accounting, and enough memory and disk for the stack, so `test-int`, `test-tools`, `test-sources`, `test-sec` and `test-gate` can run there (ADR-034) | first dispatch of `heavy-tests.yml` (runner probe and preflight) | The affected groups stay local; the sandbox is never weakened to fit a runner |

H-02 (SonarQube/PostgreSQL on tmpfs) was **withdrawn** by owner decision P-02: they use named volumes.

### Phase 01 outcomes (2026-12-07, Windows 11 + Docker Desktop 29.7.2 / WSL2 kernel 6.18; evidence in the Phase 01 report)

| ID | Outcome | Evidence |
|---|---|---|
| H-01 | **Confirmed (HTTP level).** `/sonarqube` behind nginx: status, 301 to `/sonarqube/`, all 31 page assets under `/sonarqube/` load, login page, API. A manual browser walkthrough is still recommended. Port 3001 fallback not used. | `make net-check` |
| H-03 | **Confirmed on Docker Desktop/WSL2.** `memory.swap.max = 0`, swap never used, writer OOM-killed at the limit; a swap-allowed control did swap (proves the probe). Native Linux: Phase 08. | `make swap-check` (ST-DATA-03) |
| H-04 | **Confirmed on Docker Desktop/WSL2.** No route and no external DNS for scanner, SonarQube, PostgreSQL. | `make net-check` (ST-NET-01, ST-SQ-05) |
| H-07 | **Confirmed on this workstation:** Docker Desktop's VM reports `vm.max_map_count = 1048576` without any host change. WSL2 Engine method documented in the RUNBOOK, not tested. | `make preflight` |
| H-08 | **Confirmed.** All five services run with a read-only root filesystem (writable paths: tmpfs and named volumes only). | `make harden-check` |
| H-22 | **Confirmed on Docker Desktop.** `local` driver, `max-size=10m`, `max-file=3`, `docker logs` works. | `docker inspect`, report §7 |
| H-23 | **Separate tool UID: not possible** with `cap_drop: ALL` + `no-new-privileges` (no `setuid`). **Fallback applied:** secret only in the worker's environment, removed from `os.environ` at start, process non-dumpable, tools will get an allowlisted environment (`scrubbed_env`, unit-tested; no tools exist yet), no secret files in the scanner. Same-UID read of `/proc/1/environ` denied. Design review of process separation stays open for Phase 02/03. | `make net-check` (H-23 section), `scanner/tests` |
| H-25 | **Confirmed at rest:** SonarQube 1.49 GiB of 2.5 GiB, stack 1.70 GiB (≤ 3 GiB). Behaviour during analyses: Phase 03 (H-24). | `make measure` (PT-01) |
| H-26 | **Open.** Docker Desktop gives the `public` network a route out regardless of the masquerade option. Native Linux test pending. | `make net-check` (WARN) |

### Phase 02 outcomes (2026-12-07/08, same workstation; evidence in the Phase 02 report)

| ID | Outcome | Evidence |
|---|---|---|
| H-23 | **Superseded by ADR-027 (correction 1.2).** The scanner no longer holds the secret in any form it could use: only its SHA-256 verifier is mounted; no secret in the environment, the container metadata or files; the worker API also requires the backend's address. A tool process (`secret-probe` scenario) cannot read `/proc/1/environ` or `/proc/1/mem`, finds no secret and is refused by the worker API. | `make net-check` (worker section), `engine_check.py` |
| H-27 | **Confirmed (ADR-028 option C)** in Microsoft Edge 158 (Chromium) and Firefox 161. Cookies and `localStorage` are not shared in either direction, `fetch` is blocked both ways, the SonarQube origin is not frameable (CSP `frame-ancestors`), COOP severs the opener, and the platform `/sonarqube/` lands on the SonarQube origin. Other browsers (Safari) not tested. | `make test-browser` (ST-WEB-10), `make net-check` (ST-WEB-09) |
| H-28 | **Supported, not proven; validated continuously** (ADR-027 approved on this condition). ST-NET-11 refuses every forged-header request from the scanner and SonarQube; all containers run with `cap_drop: ALL` (ST-HARD-01). Re-run on every `make test-sec`. | `make net-check`, `make harden-check` |
| H-29 | **Confirmed in the installed browsers:** `sonar.localhost:<port>` resolves to the loopback without host configuration in Edge 158 and Firefox 161, and the SonarQube UI renders with zero CSP violations. Through an SSH tunnel it follows from the same mechanism (browser-side resolution, same forwarded port) but was not exercised. Option B not needed. | `make test-browser` (ST-WEB-10) |
| H-30 | **Confirmed on Docker Desktop/WSL2:** kernel 6.18.58 offers Landlock ABI 7 to the scanner under the default seccomp profile (filesystem, TCP, signal and abstract-socket scopes). Native Linux, VPS and Azure: Phase 08. | `make test-int` (isolation section), `scanner/tests/test_isolation.py` |


### Phase 03 outcomes (2026-12-08, same workstation; evidence in the Phase 03 report)

| ID | Outcome | Evidence |
|---|---|---|
| H-06 | **Superseded (ADR-032 item 7, approved 2026-12-08).** Trivy's own downloader is never used: a confined standard-library fetcher pulls `trivy-db:2` through the gateway maintenance window (`mirror.gcr.io`, then `ghcr.io`, whose blobs redirect to `pkg-containers.githubusercontent.com`) and verifies the layer digest and size. It works end to end, so the build-time fallback is not needed. | `make test-tools` (DB section), `scanner/tests/test_vulndb.py` |
| H-09 | **Confirmed** on Community Build 26.12: public `dsp-*` project, project analysis token (create, revoke, absence by search), Compute Engine task status, issues, hotspots, measures, quality gate, project deletion. Cancelling a CE task is unit-tested only (no CE task was pending when the integration cancel ran). | `make test-tools`, `make test-int` (discard), `backend/tests/test_sonar_analysis.py`, `test_sonar_flow.py` |
| H-10 | **Confirmed.** `-Dproject.settings=<platform file>` plus `-D` overrides: a repository `sonar-project.properties` with another host, key and `sonar.exclusions=**/*` changed nothing. | `make test-tools` (malicious repository; ST-CFG-01, ST-NET-03) |
| H-15 | **Confirmed** on the pinned versions: Gitleaks `--redact`, `--exit-code 0`, `--max-target-megabytes`; Checkov `--soft-fail`, `--skip-download`, `--download-external-modules false`; Semgrep `--metrics off`, `--disable-version-check`, `--oss-only`. Findings never fail a tool (FT-CLS-03). | `scanner/tests/test_real_adapters.py`, `make test-tools` |
| H-16 | **Resolved.** Semgrep coverage follows the pinned rule pack: rule counts per language in COVERAGE-MATRIX §3. C is FULL (verified), C++ is UNAVAILABLE (no C++ rule). | `make test-tools` (coverage probes) |
| H-16b | **Open.** Trivy's behaviour for unpinned `requirements.txt` entries was not measured. The conservative fallback is applied (REDUCED). | — |
| H-17 | **Resolved.** Checkov analyses Ansible (FULL, 8 policies) and Azure Pipelines (REDUCED: 4 policies, jobs and stages only). Helm and Kustomize are UNAVAILABLE (no renderer). SonarQube CB analyses Kubernetes manifests but reported nothing on Helm templates or Ansible, so no coverage is claimed for them. | `make test-tools` (coverage probes) |
| H-21 | **Confirmed for the synthetic fixtures.** With no route out and the gateway closed, every tool finished well within its timeout: vulnerable repository, Gitleaks 1 s, Semgrep 318 s, Trivy 1 s, Checkov 12 s, SonarScanner 25 s. A forced timeout is honoured (`TIMED_OUT`, no process left). | `make test-tools` |
| H-24 | **Confirmed for the PT-03 fixture on this workstation** (4.73 GiB Docker VM, below the R-27 prerequisite): a 996 MiB snapshot (4 × 248 MiB data files, ~270k lines, IaC) peaked at 1,802 MiB in the scanner (limit 2,816 MiB, snapshot on tmpfs included) and 3,626 MiB for the stack; no OOM kill; `PARTIAL` with reasons (Gitleaks skipped the oversized files, SonarQube JS). PT-02b (~50k lines): 2,695 MiB. A source-only 1 GiB repository and a Linux host: Phase 08. | `make test-perf` |
| H-31 | **Not pursued.** The owner approved ADR-030 option C on 2026-12-08: SonarJS stays off and the gap is reported. | — |

### Phase 04 outcomes (2026-12-08, same workstation; evidence in the Phase 04 report)

| ID | Outcome | Evidence |
|---|---|---|
| H-05 | **Confirmed.** git clones through the `CONNECT` gateway with `http.proxy` (window token as Basic proxy credentials in `GIT_CONFIG_*`): a public repository cloned with `--depth 500` inside a window opened for `github.com` only, closed with every tunnel terminated before `SCANNING`. | `make test-sources` (Git section), `scanner/tests/test_sources_git.py` |
| H-11 | **Not tested: needs a real Entra registration and an Azure DevOps organization** (owner action, RUNBOOK §9.6). The bearer path (`http.<origin>.extraHeader` in `GIT_CONFIG_*`) is implemented and unit-tested for its argv and environment only. Fallback ready: Azure DevOps PAT (`Code (Read)`). | `test_sources_git.py`, `backend/tests/test_providers.py` |
| H-12 | **Not tested: needs a real registration.** The request is verified offline with the real MSAL 1.39.0: scope `499b84ac-1321-427f-aa17-267ca6975798/.default` plus the OIDC scopes only, PKCE S256, one host. What the issued token carries is not verified. | `test_providers.py` (real-MSAL flow) |
| H-13 | **Not tested: needs a real GitHub App.** The redirect URI the platform sends is `http://127.0.0.1:<port>/api/providers/github/callback`. | — |
| H-14 | **Not tested: needs a real organization and tenant.** Both outcomes are documented (RUNBOOK §9.6/§9.7: PAT fallback). | — |
| H-18 | **Confirmed for a small fixture on Docker Desktop/WSL2:** a Windows-path bind mount (read-only) is readable by the non-root scanner UID, and a write fails (`Read-only file system`). Performance on large trees is not measured (Phase 08). | `make test-sources` (local section) |
| H-32 | **Confirmed.** The runner probe of every heavy job on `ubuntu-24.04` (image 20261129.29.1) measured kernel `7.0.0-1020-azure`, LSMs `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`, Landlock ABI 8 in an unprivileged container, cgroup v2, 15.6 GiB of memory, 3 GiB of swap and 85 GB of free disk. `sec`, `int`, `tools`, `sources` and `gate` run there (ADR-034). | heavy-tests runs 48164750395 and 48166437929 |

---

## Phase 00 — Project Planning *(closing)*

**Objectives:** approved architecture, requirements, security model, risks and plan.
**Dependencies:** none.
**Tasks:** done. Includes this final review: storage, egress, coverage, Entra, CSRF and state-model corrections.
**Deliverables:** README, CLAUDE.md, ARCHITECTURE, REQUIREMENTS, ROADMAP, SECURITY, THREAT-MODEL, TESTING-STRATEGY,
DECISIONS, IMPLEMENTATION-PLAN, COVERAGE-MATRIX, `reviews/PHASE-00-FINAL-REVIEW.md`.
**Tests:** documentation review. Every requirement maps to a phase and a test family. Every threat maps to controls
and tests (THREAT-MODEL §5).
**Acceptance criteria:** see the final review §9.

---

## Phase 01 — Docker Foundation

**Objectives:** reproducible, hardened five-container stack with the final network topology (scanner isolated),
scanner tmpfs, SonarQube/PostgreSQL on named volumes, SonarQube bootstrapped securely. Infrastructure hypotheses
resolved. Resource baseline measured. No business logic.
**Dependencies:** owner decisions on RR-1…RR-8 (P-04) and the owner's final confirmation.
**Tasks:**
1. Pin versions and digests:
   - SonarQube Community Build (latest 26.x);
   - PostgreSQL 17;
   - nginx-unprivileged;
   - Python 3.13 slim;
   - Node 24 (build stage).
   Record them in `VERSIONS.md`.
2. `compose.yaml`:
   - networks `edge`, `sonar-ui`, `core`, `db` (all internal) and `egress` (backend only);
   - scanner attached to `core` only;
   - tmpfs mounts with sizes and modes;
   - `mem_limit == memswap_limit`, `cpus`, `pids_limit`;
   - health checks and `depends_on: service_healthy`;
   - logging driver with rotation;
   - only `127.0.0.1:3000:8080` published.
3. Hardening: non-root, `cap_drop: ALL`, `no-new-privileges`, read-only rootfs (H-08 for sonarqube/postgres).
4. Frontend skeleton: Vite build → nginx-unprivileged, security headers, Host allowlist, `/api` and `/sonarqube`
   proxies, `client_max_body_size 200m`.
5. Backend skeleton: FastAPI `/api/health`, redacting logger, Host/Origin/custom-header guards (ADR-024 skeleton),
   1 Uvicorn worker.
6. Scanner skeleton: worker `/health` with shared-secret auth. Tool user separated from the worker user (H-23).
7. SonarQube config: telemetry off, update centre off, `sonar.forceAuthentication=false`, default project visibility
   private, `sonar.web.context` (H-01), heap tuning, logs to tmpfs/stdout.
8. **Resource baseline (PT-01, PT-05, H-25):** measure the stack at rest and at cold start with the initial limits
   (ARCHITECTURE §12). Tune SonarQube heaps. Record the results.
9. `bootstrap.sh` (idempotent; SonarQube/PostgreSQL volumes persist):
   - generate secrets with a CSPRNG (first run only);
   - set the admin password;
   - set `sonar.forceAuthentication=false` via the settings API;
   - set default project visibility to private;
   - verify that anonymous users can only browse.
10. `preflight.sh`:
    - Docker Engine ≥ 26, `vm.max_map_count`/`fs.file-max` (H-07), free disk;
    - memory available to Docker, reported against the targets as a warning, not a hard requirement;
    - WSL2 checks.
11. `harden-check.sh` (ST-HARD-01/02). Network isolation check (ST-NET-01).
12. Makefile (`up`, `down`, `logs`, `bootstrap`, `preflight`, `reset`, `check`). `.gitignore`, `.dockerignore`,
    `.editorconfig`.
13. Runbook draft (`docs/RUNBOOK.md`): Linux, Windows + Docker Desktop, Windows + Docker Engine in WSL2.

**Deliverables:** compose files, Dockerfiles (skeletons), nginx config, scripts, `VERSIONS.md`, runbook draft, an
H-01…H-04/H-07/H-08/H-22 resolution note, and a measured resource baseline.
**Tests:** `docker compose config`, Hadolint, ST-HARD-01/02, ST-NET-01, ST-SQ-03, ST-SQ-05, ST-DATA-03 (swap), PT-01,
PT-05. Smoke test on Windows/Docker Desktop (development workstation). Linux smoke test when a Linux host is
available.
**Acceptance criteria:**
- `make up` on a clean machine → 5 healthy services in ≤ 4 min (images present).
- ST-HARD-01/02 and ST-NET-01 pass. The scanner cannot resolve or reach any external host.
- Stack at rest ≤ 3 GiB (PT-01). Any deviation is reported to the owner with measurements, never silently accepted.
- SonarQube: default admin rejected, telemetry off, anonymous users can only browse.
- No secrets in git. `make reset` returns to a pristine state.
- Each Phase-01 hypothesis is marked confirmed, or its fallback is applied and documented. The ADR-012 fallback (port
  3001) is used only if H-01 fails.

---

## Phase 02 — Scan Engine

**Objectives:** full lifecycle with a fake adapter: single-slot lock, tmpfs workspaces, sequential executor, statuses,
classification, SSE progress, cancellation, failure isolation, retention, purge, startup sweep, **egress gateway**.
**Dependencies:** Phase 01.
**Tasks:**
1. Shared schemas (worker API, finding, status, coverage).
2. Scanner: worker API, workspace manager (tmpfs, capacity accounting), sandbox runner, `SequentialExecutor`,
   adapter registry, `FakeAdapter` (succeed/limited/fail/timeout/slow/findings-exit-code).
3. Backend:
   - state machine and `classification.py` (ADR-023);
   - single-slot lock, scanner client, SSE;
   - retention scheduler (fake clock);
   - Discard, idempotent purge, startup sweep.
4. **Egress gateway** (ADR-021, owner conditions P-01):
   - `CONNECT`-only, scanner-only (not a generic proxy);
   - deny by default, explicit allowlists (`DSP_EGRESS_GIT_HOSTS`, Trivy registries) and per-window single target;
   - IP class checks and pinning;
   - source and token checks, caps;
   - "no window during `SCANNING`/`FINALIZING`" invariant, and window close terminates every open tunnel before
     `SCANNING` (RR-1 condition, ST-NET-10).
   It is standard library only, with no new dependency.
5. Upload streaming path (`POST /api/uploads` → worker intake) with the ADR-024 guards.
6. Request guards complete (ADR-024). In-memory rate limiting.
7. API source restriction (T-25, Phase 01 finding): `/api/*` served only to the frontend's `edge` address;
   ST-NET-11.

**Tests:** FT-CLS-01, FT-CAN-01, FT-RET-01, ST-NET-02/04/05/06/07/08/09/10/11, ST-WEB-01…05, ST-DATA-02/04, ST-ZIP-04 (upload
cap), unit coverage floors.
**Acceptance criteria:**
- FR-ANL-01…08, 12, 13, 14 and FR-RET-01…05 demonstrated with the fake adapter.
- Cancel: process group gone ≤ 10 s, workspace wiped ≤ 15 s.
- No workspace survives discard, expiry, cancel, failure or restart.
- Gateway: 100 % of the ST-NET matrix refused outside windows.
- Coverage ≥ 90 % on `egress`, `analyses`, `sandbox`.

**Final review (owner's "Phase 02 Final Review & Gate Validation", 2026-12-07/08):**
- *Approved by the owner:*
  - ADR-027, with H-28 kept as a continuously validated hypothesis;
  - ADR-028 option C, with option B only as the fallback if H-29 fails;
  - `coverage` 7.18.0 as a dev-only dependency;
  - the nginx 201 MiB limit on `POST /api/uploads` (the per-file limit stays 200 MiB);
  - the internal route changes (worker `/uploads/{id}`, `/internal/sonar-gate`, `/livez`);
  - the deletion of `scanner.env`;
  - the Trivy registry list changes.
- *Added tasks:*
  8. ADR-028 option C: SonarQube on `sonar.localhost:<port>`, same published port; browser validation (H-27, H-29).
  9. SonarQube cleanup reliability: in-memory registry, retries with backoff, confirmation by search,
     reconciliation sweep, explicit discard outcome, gate closed while a cleanup is pending.
  10. Egress gateway closure confirmed per tunnel; fail closed on an unconfirmed close.
  11. Same-UID isolation of tool processes: Landlock (ADR-029, proposed), snapshot guard.
  12. Workspace wipe confirmation; a residual workspace blocks new jobs.
- *Added tests:* ST-NET-13, ST-WEB-09/10, ST-SQ-07 (SonarQube origin), ST-DATA-07/08, ST-ISO-01…04.
- *Results:* `docs/reviews/PHASE-02-IMPLEMENTATION-REPORT.md`.

---

## Phase 03 — Scanner Integration

**Objectives:** five adapters with coverage plans, normalization, severity mapping, dedup, masking. Offline. No
egress during scans.
**Dependencies:** Phase 02.
**Tasks:**
1. Scanner image: pinned, verified tools. SonarScanner CLI. Vendored Semgrep rules. Hardened gitconfig. No
   helm/kustomize.
2. Inventory module (languages, ecosystems, IaC).
3. Adapters, each with command builder (ADR-018), `applicability`, `coverage_plan`, run, parse and exit-code mapping
   (H-15):
   - Gitleaks: dir/git modes, `--redact`, history cap reporting.
   - Semgrep: local rules, `--metrics off`.
   - Trivy: `fs`, offline flags, licence scanner opt-in (Q-06), DB age.
   - Checkov: IaC frameworks, no API key, no external modules, Helm/Kustomize/CDK → UNAVAILABLE.
   - SonarQube:
     - per-analysis public project and project analysis token (H-09);
     - CLI overrides (H-10);
     - `sonar.exclusions` including `**/*.java`;
     - Java/C#/VB.NET UNAVAILABLE, Kotlin REDUCED;
     - CE wait and issue/hotspot/measure retrieval;
     - cleanup.
4. Normalization, severity mapping tables, fingerprints, dedup, masker.
5. "Update vulnerability databases" maintenance action through a gateway window (H-06).
6. Coverage report assembly. Edition limitations text.
7. Gitleaks vs Betterleaks note (ADR-019). Update COVERAGE-MATRIX with the H-16/H-17 outcomes.
8. Analysis benchmarks PT-02 and PT-03 (H-24). Tune the scanner limit and tmpfs size. Before this task, the
   development workstation needs ≥ 6 GiB for Docker, or a Linux benchmark host (R-27).

**Tests:** adapter protocol (§7) for every tool, FT-CLS-02/03, FT-COV-01/02, ST-CFG-01…05, ST-EXEC-01…05, ST-NET-03,
ST-SQ-01/02/04, ST-SEC-02, ST-LINK-01, FT-FAIL-01, PT-02, PT-03. Phase 01 carry-over: check what SonarQube's Compute
Engine leaves in `sonarqube_data/temp` after a task and after a restart (SECURITY §9 row "SonarQube temp directory").
**Acceptance criteria:**
- Every COVERAGE-MATRIX §7 example yields the expected classification.
- `polyglot-vuln` → `PARTIAL` with the expected gaps. `python-clean-locked` → `COMPLETED`.
- `hostile-config` changes nothing.
- No outbound connection attempt succeeds during scans (gateway log shows none allowed).
- Secrets masked in all normalized output.
- No `sonar.java.binaries` property is set anywhere.
- Stack peak during an analysis ≤ 6 GiB (PT-02). A 1 GiB repository fits (PT-03), or the deviation is reported to the
  owner for a decision.

---

## Phase 04 — Source Providers *(approved by the owner 2026-12-08, PR #1 merged; report:
[PHASE-04-IMPLEMENTATION-REPORT.md](reviews/PHASE-04-IMPLEMENTATION-REPORT.md))*

**Objectives:** GitHub, Azure DevOps (Entra), Git URL (public/private), local directory, ZIP.
**Dependencies:** Phase 02 (Phase 03 for E2E).
**Tasks:**
1. Session store (opaque cookie, idle/absolute timeouts, rotation).
2. GitHub App flow (web flow + PKCE S256), installations → repos → branches, read-only client allowlist, refresh
   rotation, fine-grained PAT fallback, registration runbook (H-13).
3. Entra:
   - MSAL auth code + PKCE, `.default` of a registration limited to `vso.profile` + `vso.code` (H-12);
   - accounts/profile/projects/repos/refs listing;
   - clone via bearer (H-11) or PAT fallback;
   - manifest redirect runbook, MSA and tenant-consent guidance (H-14).
4. Git URL provider: validation, host allowlist `DSP_EGRESS_GIT_HOSTS` (error `EGRESS_HOST_NOT_ALLOWED`, P-01),
   temporary credential via `GIT_ASKPASS`, acquisition window.
5. Local directory provider: allowlist config, read-only mounts, containment, snapshot copy without links (H-18).
6. ZIP provider: safe extractor in the scanner.
7. Shallow/history clone (depth 1 / ≤ 500), capacity checks.
8. Disconnect endpoints.

**Tests:** provider contract, ST-ZIP-01…06, ST-PATH-01…03, ST-LINK-02, ST-INJ-01…03, ST-WEB-06/07, ST-SEC-01/03,
ST-PRV-01…03 (manual for real accounts), ST-EXEC-01…03.
**Acceptance criteria:**
- All five sources complete an analysis end to end.
- Canary credentials never leak.
- Malicious-input corpora are 100 % rejected.
- Least-privilege registrations work. Fallbacks work.
- Limitations are documented in the UI and runbook.

---

## Phase 05 — Reporting Engine *(in progress, approved to start by the owner 2026-12-08)*

**Objectives:** result APIs and JSON/HTML/PDF exports with classification, coverage and limitations.
**Dependencies:** Phase 03.
**Tasks:** result query API (summary, filters, per-tool, coverage). JSON schema v1. Jinja2 HTML (EN/PT-BR). WeasyPrint
PDF with a deny-all fetcher. Streaming with `no-store`. Exports blocked during `PURGING`.
**Tests:** schema validation, ST-XSS-01…04, FT-COV-03, export size/time (10k findings PDF ≤ 60 s), no stored export
files.
**Acceptance criteria:** FR-RES-*, FR-EXP-*, FR-COV-02/03 met. Exports make no external requests.

---

## Phase 06 — Frontend & UX

**Objectives:** premium, complete UI.
**Dependencies:** Phases 04, 05.
**Tasks:**
1. Design system (dark default and light), accessible severity scale.
2. Shell and Settings (language, theme).
3. Source wizard.
4. Progress view with per-tool statuses and cancel.
5. Results: classification banner, coverage panel, limitations, consolidated and per-tool views, finding drawer,
   SonarQube link with the unmasked-code warning, retention countdown, Discard.
6. Export menu.
7. i18n (en, pt-BR).
8. Error, empty and loading states.

**Tests:** Vitest, E2E 1–5, axe, responsive snapshots, CSP compliance, `localStorage` assertion.
**Acceptance criteria:** FR-UI-* met. 0 i18n gaps. 0 serious/critical axe violations. No CSP violations. Owner design
sign-off.

---

## Phase 07 — Security & Privacy

**Objectives:** verify every control and threat, finalize SSH-tunnel remote deployment and erasure procedures.
**Dependencies:** Phase 06.
**Tasks:** threat-model walkthrough (every T-xx with passing tests). `compose.remote.yaml` guard and runbook (VPS, Azure
VM, NSG). `make reset`. FDE/swap/hibernation guidance. Full canary suite. Log content audit. ZAP baseline. Dogfood
scan. Residual-risk sign-off.
**Tests:** full §5 catalogue, ST-REM-01/02, ST-DATA-01…06.
**Acceptance criteria:** 0 open High/Critical findings. All T-xx traced to passing tests. Residual risks signed off.

---

## Phase 08 — Validation & Testing

**Objectives:** prove the release candidate on every supported target.
**Dependencies:** Phase 07.
**Tasks:** platform matrix (Linux, Windows + Docker Desktop, Windows + Engine in WSL2, VPS, Azure VM; arm64 best effort
H-20). Performance (NFR-PERF, PT-01…05, including PT-04 on a 4 vCPU / 8 GiB VM). Egress capture audit (packet/DNS capture shows only allowed destinations during windows,
none during scans). Full traceability matrix. Fixes. Release automation beyond the project CI of ADR-034 (Q-07, revised).
**Acceptance criteria:** all release gates green. Every Must requirement traced to a passing test. Budgets met or
deviations approved.

---

## Phase 09 — Release v1.0.0

**Objectives:** reproducible, documented release.
**Dependencies:** Phase 08 and owner approval.
**Tasks:** freeze `VERSIONS.md`. Reproducible builds and digests. SBOM. CHANGELOG. Operator guide. **pt-BR user guide**
(Q-08). Update procedure. Third-party licence notices. Final licence review (Semgrep Rules License). Tag only after
explicit owner approval.
**Acceptance criteria:** owner sign-off. A clean install from the documentation alone succeeds.
