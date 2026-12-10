# Implementation Plan

> Status: **Phase 06 revision (2026-12-10)**; current phase 06 — Frontend & UX (in progress, branch
> `feat/phase-06-frontend-ux`). Phase 05 approved by the owner (gate 2026-12-09, PR #2 merged 2026-12-10; ADR-035
> approved as proposed; RR-11 and RR-12 accepted with their conditions; RR-10 not accepted as it is: ADR-035 options
> 2, 3 and 5 are to be implemented in Phase 07 with their own ADR and tests, not applied yet). Phase 07 starts only
> after the owner approves the Phase 06 gate and merges its PR. For every phase: objectives, dependencies, tasks,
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
| H-33 | A 10,000-finding PDF export (ADR-035 items 5, 6 and 11) stays within the backend's 512 MiB (`mem_limit == memswap_limit`) on the reference host (4 vCPU / 8 GiB, ARCHITECTURE §12), with the retained analyses' results in memory, without an OOM kill | 05 (local, heavy `int` group) / 08 (reference host) | If it fails on the reference host (Phase 08), the owner decides (ADR-035 consequences): raise the backend's `mem_limit` within the ≤ 6 GiB stack peak, lower the PDF cap, or a chunked render merged with `pypdf` (a new dependency, needs approval). Owner, 2026-12-09: RR-11 is accepted on condition that this hypothesis holds on the reference host (Phase 08); no compose change until then. Meanwhile the PDF child runs at `oom_score_adj` 1000 from its `exec` (ADR-035 item 5), so at the limit the OOM killer normally picks it: the export fails and the API survives. Not absolute, and no test in the repository exercises an OOM kill: an API that alone holds about the whole 512 MiB can still be the victim (RR-11; local measurements during a review, not validated bounds: API killed in 4 of 38 runs at about 0.8–1.5 MiB free before the spawn with the child already at 1000, in none of 74 at 2 MiB or more; ADR-035 item 11). A backend `oom_score_adj` of -500 closed that gap in the review (child killed in 16 of 16 runs at about 1–1.7 MiB free), but it changes the host-level OOM order against the other containers and a compromised child could lower its own score to -500 too: not chosen by the owner (2026-12-09), not applied |
| H-34 | Running the PDF child under the ADR-029 Landlock launcher would restrict signals, ptrace, filesystem access and TCP for it, but not `prlimit(2)` on the API or the cgroup pids limit (ADR-035 consequences; not measured) | 07 (the owner chose this option on 2026-12-09, with ADR-035 options 2 and 3; own ADR and tests; not applied yet) | If it fails, ADR-035 options 2 (`prctl(PR_SET_DUMPABLE, 0)` in the API at startup) and 3 (an orphan sweep by the API after each PDF job), which do not depend on it, are implemented in Phase 07 without option 5, and the Landlock part returns to the owner in the Phase 07 ADR. Option 1 (accept RR-10 as documented) was not chosen. Option 4, `oom_score_adj: -500` for the backend container, addresses RR-11 only (H-33) and was not chosen |
| H-35 | Derived consequences of code execution in the PDF child (RR-10, THREAT-MODEL T-43 residual (1) and T-44) and, for the restart item, of an OOM kill of the API without a compromise (RR-11, RUNBOOK §10.3): `/run/secrets` is readable on the running stack (mode 0444, 0644 for the optional client secrets: `deploy/scripts/bootstrap.sh`); the ADR-027 peer checks cannot tell the child from the API (shared network namespace); with the worker secret and the backend's address it can call the scanner's internal API as the backend; with the SonarQube admin password it can administer SonarQube on `core`; `/proc/<API pid>/mem` is readable at Yama `ptrace_scope` 0 ([Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html); refused at 1 in a review); it has direct outbound Internet access through the non-internal `egress` bridge (`deploy/compose.yaml`); a grandchild that leaves the child's process group with `setsid()` (the escape is measured in review) keeps all of this access while later analyses run, until the container restarts (no orphan sweep kills it); the backend container restarts after the API is killed (`restart: unless-stopped`). Derived from `compose.yaml`, `bootstrap.sh`, the backend Dockerfile and the kernel documentation, not measured | not planned (owner decision 2026-12-09: RR-10 is to be reduced in Phase 07 by ADR-035 options 2, 3 and 5, not applied yet) | None needed for the other items: RR-10 is assessed as if every consequence holds, and one that proves false only narrows it. The restart is the exception: if the backend does not restart after the API is killed, it stays down until the operator starts it again (`make up`, RUNBOOK §4); RR-10 and RR-11 then also include that downtime, and RUNBOOK §10.3 must tell the operator to look for a stopped backend container instead of a higher RestartCount |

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

### Phase 05 outcomes (2026-12-08/10; local results; CI evidence on `ab06d52`, `3ee9225` and `684d09d`)

| ID | Outcome | Evidence |
|---|---|---|
| H-33 | **Measured locally and in CI on the current launch (`choom`/`prlimit`, `pdf_child`, `on_spawn`; cgroup peak 461/481/487/496/501/512 MiB locally, 434/435/435/435/435 MiB in CI; no OOM kill); locally the margin is gone; Phase 08 host pending (owner, 2026-12-09: stays a hypothesis, no compose change).** Not a validated bound. CI, commit `ab06d52`, `int` group on a GitHub-hosted runner (4 CPUs, 15 GiB; heavy-tests runs 48315991609 and 48317876620): PDF in 16.6 s in both runs, `memory.peak` 434 MiB and 435 MiB of 512 MiB, no OOM kill; on commit `3ee9225` (documentation only, run 48367007105): 9.6 s, 435 MiB, no OOM kill; on the gate commit `684d09d` (heavy-tests runs 48383551116, `int`, and 48385449012, `all`): 9.8 s and 10.2 s, `memory.peak` 435 MiB of 512 MiB in both, no OOM kill ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §9 and the gate addendum). Local, 2026-12-09, development workstation (Docker Desktop on WSL2, Docker VM 4.73 GiB). Running stack, `deploy/tests/report_check.py`, test overlay, six runs (runs 5 and 6 with the stage-5 fix, run 6 with the harness committed as `5be7ff9`), all checks passed except run 6's memory-peak check: PDF in 33.6 s, 39.4 s, 22.0 s, 22.1 s, 17.9 s and 16.7 s; the backend cgroup's `memory.peak` (cumulative since the container started, page cache included, up to two 10,000-finding analyses retained) 461 MiB, 481 MiB, 487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB; no OOM kill. Runs 3–6 ran after a host reboot, in the same restarted backend container, so each of their peaks covers the earlier ones; all six used the same images, whose backend code equals commit `ab06d52` except docstrings and comments in `backend/app/reporting/pdf.py`. Locally the margin is gone: run 6's stage-2 reading showed the cumulative peak at the limit, with 54 limit hits (`memory.events` `max`, read at 15:37) and no OOM kill (an environment failure of that check on a long-lived container, not gate evidence, but evidence for this hypothesis and RR-11; Phase 05 report §10.15). Outside the stack, one CPU (`docker --cpus 1`, dev image, `PdfJob` with the current launch, without `on_spawn`), four runs: render 34.6 s (the first run; its cause is not established), 19.9 s, 20.5 s and 23.1 s; child peak RSS 309 MiB, parent 114 MiB (ADR-035 item 11). **OOM preference at the limit: measured during a review only** (an ad-hoc harness in the backend image with the compose limits, not in the repository; local measurements, not validated bounds): API killed in 4 of 38 runs at about 0.8–1.5 MiB free before the spawn although the child was already at 1000, in none of 74 runs at 2 MiB free or more; with the earlier `preexec_fn` design, in 18 of 18 at about 1 MiB; with the backend at `oom_score_adj` -500 (not applied), the child was killed in 16 of 16 at about 1–1.7 MiB. No test in the repository exercises an OOM kill. | `deploy/tests/report_check.py` stage 2 (PT-06), ADR-035 item 11 |
| H-32 | **Still holds** on the Phase 05 heavy runs (commit `ab06d52`, runs 48315991609 and 48317876620): Landlock ABI 8 in an unprivileged container, cgroup v2, 4 CPUs, 15 GiB of memory, 3 GiB of swap, Docker 28.0.4; kernel `7.0.0-1020-azure`, except the `sec` job of run 48317876620 on `7.0.0-1018-aws`. Also on run 48367007105 (commit `3ee9225`): Landlock ABI 8 on every heavy job; kernel `7.0.0-1018-aws` for `test-int` and `test-gate`, `7.0.0-1020-azure` for the others. The gate runs on `684d09d` (48383551116, 48385449012) were green. | heavy-tests runner probe |
| H-07 | **Not stable on this workstation.** Confirmed in Phase 01 (Docker Desktop's VM at 1048576 with no host change), but on 2026-12-09 the same VM reported 1048576 before a Windows reboot and 262144 after it, and the preflight blocked a local rebuild. The cause is not established. Hypothesis, not tested: one VM runs every WSL2 distribution and these kernel settings apply to all of them (`fs.file-max` changed in the same interval), so the earlier 1048576 may have been set by another WSL distribution's sysctl settings, not by Docker Desktop; if so, the Phase 01 outcome depended on that distribution. The owner restores it; the restore methods (RUNBOOK §6.2, from Elastic's documentation for Docker Desktop's WSL 2 backend) were not tested here. The platform never changes it. | `make preflight` ([Phase 05 report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §10.13) |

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
  11. Same-UID isolation of tool processes: Landlock (ADR-029), snapshot guard.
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

## Phase 05 — Reporting Engine *(approved by the owner 2026-12-09, PR #2 merged 2026-12-10)*

Report: [PHASE-05-IMPLEMENTATION-REPORT.md](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).

**Objectives:** result APIs and JSON/HTML/PDF exports with classification, coverage and limitations.
**Dependencies:** Phase 03.
**Tasks:** result query API (summary, filters, per-tool, coverage). JSON schema v1. Jinja2 HTML (EN/PT-BR). WeasyPrint
PDF with a deny-all fetcher. Streaming with `no-store`. Exports blocked during `PURGING`.
**Tests:** schema validation, ST-XSS-01…04, FT-COV-03, export size/time (10k findings PDF ≤ 60 s), no stored export
files.
**Acceptance criteria:** FR-RES-*, FR-EXP-*, FR-COV-02/03 met. Exports make no external requests.

**Implementation status (2026-12-10; gate approved by the owner 2026-12-09, PR #2 merged into `main` as `df09a4f`).**
Details in [ADR-035](DECISIONS.md) (approved 2026-12-09; "item" below refers to it). Implemented with tests; the
local results and the CI evidence, including the gate runs on `684d09d`, are in the
[Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md).
- *Tasks:*
  - result query API: `GET /api/analyses/{id}/summary`, `.../findings` (filters, deterministic sort, pages of at most
    500, `https:` references only), `.../tools/{tool}`; `409` before the analysis is terminal, `410` while it is
    purged (item 2);
  - report contract v1: `shared/dsp_common/report.py`, `shared/schemas/report-v1.schema.json` (draft 2020-12), served
    at `GET /api/report-schema/v1`, `X-DSP-Report-Schema: 1` on every export; classification, notice, limitations,
    tool statuses and coverage before the findings; findings ordered by the report itself (severity, path, line);
    SonarQube links dropped and text masked again (items 1, 3 and 6);
  - HTML (en, pt-BR): one file, Jinja2 with autoescape and `StrictUndefined`, no script, CSP meta with the hash of
    its one stylesheet; the HTML and the PDF print the tool versions, the source and the vulnerability DB with its
    schema version, date, download time, digest, age and staleness (FR-RES-07; item 4);
  - PDF: WeasyPrint in a child process per export, `choom -n 1000 -- prlimit … -- python -P -m
    app.reporting.pdf_child`: OOM score 1000 and rlimits from `exec`, no Python code between `fork` and `exec`, the
    same values set again by the child before any third-party code loads, allowlisted environment, own session and
    process group, deny-all fetcher that aborts the render, fail closed when a wrapper, the spawn or `confine()`
    fails; at most 10,000 findings, most severe first, labelled when cut; rule appendix 300 × 600 characters (items 5
    and 6);
  - streaming with `no-store` and `attachment`, no file written, nginx `proxy_buffering off`; at most 4 exports at a
    time, of which 1 PDF (`429 EXPORT_BUSY`); rate limit `exports` (items 7 and 8);
  - exports blocked during `PURGING`: each export holds an `ExportLease` (`AnalysisManager.open_export`); `purge()`
    cancels every lease, kills a running PDF child and aborts the transfer; the lease can kill the PDF child from its
    spawn, before any input is sent; `410` during the purge, `404` after it; a client that leaves during the PDF layout
    gets its child killed (item 7);
  - dependencies: Jinja2 3.1.6, WeasyPrint 70.0 and what they require, hash-locked; Pango, HarfBuzz and DejaVu at
    exact Debian versions ([VERSIONS.md](../VERSIONS.md); item 10).
- *Tests* (the `backend/tests` files run in `make check`):
  - schema validation: `backend/tests/test_reporting.py` and `test_report_api.py` validate the exports against the
    published schema with `backend/tests/schema_validator.py` (item 9; FR-EXP-01); model/file drift:
    `scanner/tests/test_contracts.py`;
  - ST-XSS-02…04 and the PDF's no-fetch control (T-11, T-44): `backend/tests/test_report_xss.py` (hostile corpus in
    en and pt-BR, screen and print HTML; the hostile report renders to PDF with no fetch and no socket, and any
    resource reference aborts it; the PDF inspector inflates Flate streams and object streams, reads bytes after the
    zlib end and decodes hex and UTF-16BE strings, each with a positive control; bare URL words are never linked).
    `https:` references only in the exports (`test_reporting.py`) and in the findings API (`test_report_api.py`).
    ST-XSS-01 (UI) is Phase 06;
  - FT-COV-03 (JSON, HTML, print HTML, laid-out PDF text), FR-EXP-04, FR-RES-07 (vulnerability DB rows, en and
    pt-BR), ST-SEC-01/02 in exports, the report order (severity, path, line, whatever order is stored), the PDF cap
    with its banner, the 300-entry rule appendix and the 600-character description cut (on the print HTML):
    `test_reporting.py`, `test_report_xss.py`;
  - export limits (item 8): the `exports` rate limit (exactly 20 per minute, burst 10, that bucket only), the
    4-export cap, the single PDF slot (during the layout and after the first chunk): `test_report_api.py`;
  - export lifecycle (FR-EXP-05, T-43): lease refused while purging; a purge aborts a stream and kills a rendering PDF
    child; a discard during the start kills the child at once, before `start()` returns; a lease cancelled at the
    spawn gets the child no input; a cancelled start, a client gone (before and after the first byte) and the server
    cancelling the stream kill the child; retention not extended; the API process opens no file for writing during
    the exports (audit hook, with positive controls): `test_report_api.py`;
  - the PDF child (item 5, T-44): the exact launch argv and no `preexec_fn`; OOM score 1000, the five rlimits (soft
    equal to hard), its own session and group and the allowlisted environment, read from `/proc` while it renders and
    already in force at the first observation of Python in it (set by the wrappers); `confine()` before any
    third-party module or native renderer library, in a direct run of the entry point; fail closed with a missing or
    failing wrapper, a refused spawn (a JSON `500`) or a failing `confine()`; no data can be written into a file
    (`File too large`, the file stays absent or empty); the production command fetches nothing:
    `test_report_api.py`;
  - running stack: `deploy/tests/report_check.py` stages 1–5 (queries and JSON/HTML exports; 10,000-finding PDF time,
    backend memory, files in the backend and nginx tmpfs, read-only root filesystems, retention not extended; client
    gone during the PDF layout; discard and expiry during a PDF export, the expiry stage timed on the measured render
    and checking from the backend log that the purge found the export in progress), in `make test-int` and the heavy
    `int` group; stage 2 is PT-06;
  - not tested in the repository: an OOM kill at the memory limit (H-33: review measurements only), the CPU,
    address-space and open-file limits being reached (only checked as set), and the residual risks of the PDF child
    (RR-10…RR-12, ADR-035 consequences).
- *Acceptance criteria (local results, and CI results on `ab06d52`, `3ee9225` and the gate commit `684d09d`;
  measurements, not validated bounds):*
  - FR-RES-* (API side; FR-RES-01/02 since Phase 03), FR-EXP-01…05 and FR-COV-02/03: implemented, tests above. The UI
    side of FR-RES-03/04 and FR-COV-03 is Phase 06.
  - No external requests: the HTML has no URL in any attribute, link or stylesheet (reference URLs appear only as
    text) and a CSP meta that allows only its stylesheet; the PDF fetcher refuses every URL and the render fails
    instead of skipping the resource (ST-XSS-03).
  - 10k findings PDF ≤ 60 s (FR-EXP-03), current launch (`choom`/`prlimit`, `pdf_child`), 2026-12-09: 33.6 s, 39.4 s,
    22.0 s, 22.1 s, 17.9 s and 16.7 s on the running stack (six runs on the same images, with backend code equal to
    `ab06d52` except docstrings and comments in `pdf.py`; runs 3–6 after a host reboot, in the same restarted backend
    container, so each of their peaks covers the earlier ones); outside it, one CPU, 34.6 s on the first run (its
    cause is not established), then 19.9 s, 20.5 s and 23.1 s; backend cgroup `memory.peak` 461 MiB, 481 MiB,
    487 MiB, 496 MiB, 501 MiB and 512 MiB of 512 MiB, no OOM kill (H-33). Locally the margin is gone: run 6's stage-2
    reading showed the cumulative peak at the limit, with 54 limit hits (`memory.events` `max`, read at 15:37) and no
    OOM kill (that check failed; classified environment, Phase 05 report §10.15). In CI (commit `ab06d52`, `int` group
    of heavy-tests runs 48315991609 and 48317876620, GitHub-hosted runner with 4 CPUs and 15 GiB): 16.6 s in both runs,
    `memory.peak` 434 MiB and 435 MiB of 512 MiB (78 and 77 MiB of margin), no OOM kill; on `3ee9225` (run 48367007105):
    9.6 s, 435 MiB, no OOM kill. On the gate commit `684d09d` (runs 48383551116 and 48385449012): 9.8 s and 10.2 s,
    435 MiB of 512 MiB, no OOM kill.
  - No stored export files: no new file under the backend or nginx `/tmp` after the stage-2 PDF export; root
    filesystems read-only. In-process, `test_report_api.py` records every path the API process opens for writing
    during a JSON, an HTML and a PDF export (none), and the PDF child cannot write data into a file (`RLIMIT_FSIZE`
    0).
  - Exports and the purge (same six runs): a client gone during the PDF layout left no PDF child after 1.6 s, 2.3 s,
    2.3 s, 1.5 s, 1.7 s and 1.5 s (in CI, 1.9 s and 1.3 s on `ab06d52`, 1.3 s on `3ee9225`); a discard and an expiry
    during a PDF export answered `410` and left no child; in runs 5 and 6 the backend log showed that the purge found
    the export in progress. In CI the expiry stage passed on `ab06d52` and failed on `3ee9225`: that runner rendered
    the PDF in about 10 s, so the export ended before the first retention pass after the expiry and was delivered
    complete. A test defect (the harness's timing assumption), fixed in `5be7ff9` (stage 5 starts the render on the
    measured render time and asserts that the purge found the export in progress); on the gate commit `684d09d`
    stage 5 passed on its first attempt in both `test-int` runs (48383551116, 48385449012). An expired analysis
    stays served until the next retention pass, up to about 5 s after the expiry plus the time the passes spend
    purging (within FR-RET-01): the one-pass grace. The owner decided on 2026-12-09 that retention fails closed at
    the expiry: to be implemented on the Phase 06 branch under a new ADR-036, not implemented yet ("Open before the
    gate" item 8 below). A discard during the start of a 10,000-finding PDF killed the child 0.02–0.1 ms after the
    purge began once the child was registered, with the `410` after 13–41 ms; a purge that lands during the spawn
    itself kills the child as soon as the spawn returns (3.3–6.3 ms at 2,000 findings, 15–37 ms at 10,000), before
    any input is sent (local measurements during a review, ADR-035 item 7).
  - Limits of these results: the PDF child's OOM preference at the memory limit is not absolute (RR-11, H-33, ADR-035
    item 11); a child that runs injected code has the access listed in RR-10 (ADR-035 consequences; derived
    consequences: H-35); and a child that asyncio fails to register after the spawn is left, with no input, until the
    backend restarts. Each one holds about 58 MiB (measured in review) and a pid of the backend's limits, and
    repeated occurrences accumulate, since its export frees the PDF slot (RR-12).
- *Open before the gate, and its outcome (owner, 2026-12-09; PR #2 merged 2026-12-10):*
  1. CI evidence on `ab06d52`: done. The fast CI and every heavy group (`int` first, then all of them) are green on
     commit `ab06d52` (Phase 05 report §6.1). On `3ee9225` (documentation only) the fast CI is green and the heavy
     `test-int` job failed in `report_check.py` stage 5, a test defect fixed in `5be7ff9` (Phase 05 report §10.15);
     the PR head's runs are item 7. **Outcome:** see item 7.
  2. Owner confirmation of ADR-035 item 1 (`schema_version`, which revises Approved ADR-011's `schemaVersion`),
     item 6 (PDF cap: 10,000 findings, rule appendix 300 entries × 600 characters), item 10 (the dependencies that
     ADR-011 and ADR-020 do not name, and item 5's use of util-linux `choom` and `prlimit`) and item 11 (memory
     margin of a 10,000-finding PDF, H-33), and the owner's decision on ADR-035. For item 11, the local evidence of
     2026-12-09 (repeated 10,000-finding renders in one long-lived backend container brought the cumulative peak to
     the 512 MiB limit, with 54 limit hits and no OOM kill; not gate evidence) strengthens the case for choosing one
     of its options before Phase 08; the choice is the owner's. **Outcome: ADR-035 approved as proposed**
     (2026-12-09), items 1, 6, 10 and 11 included. The memory margin stays hypothesis H-33, measured on the reference
     host in Phase 08; no compose change.
  3. Owner decisions on the PDF child's residual risks, presented one by one in THREAT-MODEL §6 (owner decision
     pending for each): RR-10 (compromised PDF renderer in the backend container; T-44 (b), T-43 (1), H-35), RR-11
     (the API can still be the OOM victim at the backend's memory limit; T-44 (a), H-33) and RR-12 (unregistered PDF
     child left until the backend restarts; T-43 (2)). Accept them as documented (SECURITY §5.6, THREAT-MODEL T-43
     and T-44), or choose among the ADR-035 options: `prctl(PR_SET_DUMPABLE, 0)` in the API at startup; an orphan
     sweep by the API after each PDF job; `oom_score_adj: -500` for the backend container (H-33); the PDF child under
     the ADR-029 Landlock launcher (H-34, not measured). None of these options is applied; each changes a security
     control or the container configuration and needs the owner's approval. **Outcome (2026-12-09):** RR-10 is not
     accepted as it is: ADR-035 options 2, 3 and 5 (`prctl(PR_SET_DUMPABLE, 0)` in the API, the orphan sweep after
     each PDF job, the PDF child under the ADR-029 Landlock launcher, the last one subject to H-34) are to be
     implemented in Phase 07 with their own ADR and tests, not applied yet; what they do not cover is to be decided
     with the Phase 07 ADR. RR-11 is accepted on condition that H-33 holds on the reference host (Phase 08). RR-12 is
     accepted with the RUNBOOK §10.3 check. `oom_score_adj: -500` (option 4) is not applied.
  4. Owner confirmation that T-45 (bidirectional-text spoofing in exports, open and not mitigated) is deferred to the
     Phase 06/07 review. **Outcome: not confirmed, still open** (2026-12-10).
  5. Owner decision on the VERSIONS.md gaps: the Debian packages' transitive dependencies are not pinned (as for the
     scanner's git), and Pyphen's bundled hyphenation dictionaries may carry narrower licences than Pyphen's code
     (the platform's reading is not a legal review). **Outcome: confirmed as known gaps** until the Phase 09 licence
     review (2026-12-09).
  6. Owner acknowledgement of the process deviations recorded in the Phase 05 report §10.13: regression tests in
     later commits than their fixes, documents and dependencies committed before the decisions that cover them,
     commit messages with superseded statements that cannot be corrected without a force-push, and `make check` run
     on the working tree before each commit batch, not on each commit, so no branch commit before `ab06d52` is
     recorded as passing it alone (CLAUDE.md workflow rule 2). **Outcome: not acknowledged yet, still open**
     (2026-12-10).
  7. Not an owner decision, not run when this list was written: on the PR head (the documentation commit that
     follows `5be7ff9`), the fast CI, then the heavy `int` group first, then `all`, their results recorded in PR #2;
     then, only if they are all green on that commit, PR #2 from draft to ready (CLAUDE.md workflow rule 11). No
     merge. The runs on `3ee9225` (the earlier head) were not all green (item 1). **Outcome: done** on the PR head
     `684d09d`: fast CI 48383565142 green; heavy-tests `int` 48383551116 green (`test-int` 208 PASS, 0 FAIL);
     heavy-tests `all` 48385449012 green (`test-sec` 234, `test-int` 208, `test-tools` 122, `test-sources` 70,
     `test-gate` 36; 0 FAIL each). Recorded on PR #2 after the merge.
  8. Owner decision on the one-pass retention grace (Phase 05 report §10.15; not a defect under FR-RET-01): `get()`
     and `open_export` do not check `retention_expires_at`, so an expired analysis (its results and its exports) stays
     served until the next retention pass, up to about 5 s after the expiry plus the time the passes spend purging other
     analyses (about 0.35 s each with a SonarQube cleanup), while `retention_seconds_left` reads 0. Document it (RUNBOOK
     §10.2 records it as observed behaviour), or fail closed at `retention_expires_at` (a product change). **Outcome:
     fail closed** (2026-12-09): from `retention_expires_at` the analysis and its exports answer as expired even
     before the retention pass purges them; to be implemented on the Phase 06 branch, with its own test, under a new
     ADR-036 that refines ADR-035 item 7; not implemented yet.

  The [Phase 05 implementation report](reviews/PHASE-05-IMPLEMENTATION-REPORT.md) §14 lists the same items; its gate
  addendum records the same outcomes.

---

## Phase 06 — Frontend & UX *(in progress since 2026-12-10)*

In progress after the owner approved the Phase 05 gate (2026-12-09) and merged PR #2 (2026-12-10).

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
9. Provider-disconnection notice (RR-9 condition): the UI states that disconnecting does not revoke the
   authorization at the provider and explains how to revoke it (RUNBOOK §9.8).
10. Backend: retention fails closed at `retention_expires_at` (owner decision 2026-12-09; under a new ADR-036 that
    refines ADR-035 item 7; not implemented yet), with its own test.

**Tests:** Vitest, E2E 1–5, axe, responsive snapshots, CSP compliance, `localStorage` assertion, the ADR-036 expiry
test (backend).
**Acceptance criteria:** FR-UI-* met. 0 i18n gaps. 0 serious/critical axe violations. No CSP violations. Owner design
sign-off.

---

## Phase 07 — Security & Privacy

**Objectives:** verify every control and threat, finalize SSH-tunnel remote deployment and erasure procedures.
**Dependencies:** Phase 06.
**Tasks:** threat-model walkthrough (every T-xx with passing tests). `compose.remote.yaml` guard and runbook (VPS, Azure
VM, NSG). `make reset`. FDE/swap/hibernation guidance. Full canary suite. Log content audit. ZAP baseline. Dogfood
scan. Residual-risk sign-off. PDF child hardening for RR-10 (ADR-035 options 2, 3 and 5: `prctl(PR_SET_DUMPABLE, 0)`
in the API, an orphan sweep after each PDF job, the PDF child under the ADR-029 Landlock launcher, H-34), with its
own ADR and tests (owner decision 2026-12-09; not applied yet).
**Tests:** full §5 catalogue, ST-REM-01/02, ST-DATA-01…06.
**Acceptance criteria:** 0 open High/Critical findings. All T-xx traced to passing tests. Residual risks signed off.

---

## Phase 08 — Validation & Testing

**Objectives:** prove the release candidate on every supported target.
**Dependencies:** Phase 07.
**Tasks:** platform matrix (Linux, Windows + Docker Desktop, Windows + Engine in WSL2, VPS, Azure VM; arm64 best
effort H-20). Performance (NFR-PERF, PT-01…05, including PT-04 on a 4 vCPU / 8 GiB VM). H-33 on the reference host
(PT-06: 10,000-finding PDF within the backend's 512 MiB; condition of RR-11). Egress capture audit (packet/DNS
capture shows only allowed destinations during windows, none during scans). Full traceability matrix. Fixes. Release
automation beyond the project CI of ADR-034 (Q-07, revised).
**Acceptance criteria:** all release gates green. Every Must requirement traced to a passing test. Budgets met or
deviations approved.

---

## Phase 09 — Release v1.0.0

**Objectives:** reproducible, documented release.
**Dependencies:** Phase 08 and owner approval.
**Tasks:** freeze `VERSIONS.md`. Reproducible builds and digests. SBOM. CHANGELOG. Operator guide. **pt-BR user guide**
(Q-08). Update procedure. Third-party licence notices. Final licence review (Semgrep Rules License; the VERSIONS.md
gaps confirmed as known gaps by the owner on 2026-12-09: the transitive Debian packages are not pinned, and the
Pyphen dictionaries' licences are not legally reviewed). Tag only after explicit owner approval.
**Acceptance criteria:** owner sign-off. A clean install from the documentation alone succeeds.
