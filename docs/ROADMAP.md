# Roadmap

> Status (2026-12-10): **Phases 00–05 approved by the owner** (Phase 05 gate approved 2026-12-09, PR #2 merged
> 2026-12-10; the fast CI and every heavy group green on its head `684d09d`; ADR-030 option C and ADR-031…035
> approved; RR-9, RR-11 and RR-12 accepted with their conditions; RR-10 not accepted as it is: ADR-035 options 2, 3
> and 5 are to be implemented in Phase 07 with their own ADR and tests, not applied yet; GitHub/Azure DevOps still
> need real registrations for ST-PRV-03 and H-11…H-14). Project CI on GitHub Actions approved by the owner (ADR-034,
> revises Q-07). **Phase 06 — Frontend & UX in progress** since 2026-12-10, after the owner approved the Phase 05
> gate (2026-12-09) and merged PR #2, under the owner's Phase 05 & 06 brief, on `feat/phase-06-frontend-ux`. Phase 07
> does not start before the Phase 06 gate is approved and its PR merged. Each phase ends with a gate that requires
> explicit human approval; the owner's brief allowed Phase 04 to start once the Phase 03 technical gate passed.
> Detailed per-phase content: [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md).

## 1. Phases

| Phase | Name | Goal | Depends on |
|---|---|---|---|
| 00 | Project Planning | Approved architecture, requirements, security model, plan | — |
| 01 | Docker Foundation | Hardened five-container stack with network isolation, scanner tmpfs and SonarQube/PostgreSQL volumes. SonarQube bootstrapped. Infrastructure hypotheses proven. Resource baseline measured. | 00 |
| 02 | Scan Engine | Worker API, executor, workspaces, lifecycle, classification, retention, cancellation, **egress gateway** (fake adapter) | 01 |
| 03 | Scanner Integration | Five adapters, coverage model, normalization, dedup, masking, offline DBs | 02 |
| 04 | Source Providers | GitHub, Azure DevOps, Git URL, local directory, ZIP | 02 (03 for E2E) |
| 05 | Reporting Engine | Result APIs, JSON/HTML/PDF with coverage and limitations | 03 |
| 06 | Frontend & UX | Complete UI, i18n, themes | 04, 05 |
| 07 | Security & Privacy | Full verification of controls, remote SSH-tunnel deployment, erasure procedures, PDF child hardening (RR-10) | 06 |
| 08 | Validation & Testing | E2E, performance, egress audit, platform matrix (Windows/WSL2, Linux, VPS, Azure) | 07 |
| 09 | Release v1.0.0 | Reproducible release, pt-BR user guide | 08 |

```
00 ─► 01 ─► 02 ─┬─► 03 ─┬─► 05 ─┐
                └─► 04 ─┴───────┴─► 06 ─► 07 ─► 08 ─► 09
```

Security is continuous: each phase implements and tests its own controls. Phase 07 is consolidation and verification.

## 2. Milestones

| Milestone | Definition (measurable) |
|---|---|
| M1 (end of 01) | `make up` → 5 healthy services ≤ 4 min. ST-HARD-01/02 and ST-NET-01 pass. PT-01 (≤ 3 GiB at rest) measured. Infrastructure hypotheses H-01, H-03, H-04, H-07, H-08, H-22, H-25 resolved. |
| M2 (end of 03) | A ZIP analysed by all five tools via the API, with correct classification and coverage for all fixtures (FT-CLS-02). *Phase 03:* met with generated synthetic sources through the API (test overlay); the ZIP intake itself is Phase 04 (deviation in the Phase 03 report). |
| M3 (end of 04) | All five sources work. ST-SEC-01 passes for every credential type. *Phase 04:* ZIP, Git URL and local directory work end to end on the stack; ST-SEC-01 passes for the Git URL credential (stack) and the OAuth/PAT credential path (unit level, fakes). GitHub and Azure DevOps end to end need real registrations (ST-PRV-03, H-11…H-14): **not met yet** (Phase 04 report §10). |
| M4 (end of 06) | E2E journeys 1–5 pass in both languages and themes. |
| M5 (end of 08) | All release gates green. Egress capture audit documented. |
| M6 (end of 09) | v1.0.0 tagged after owner approval. |

## 3. Risk register

P = probability, I = impact (L/M/H). Status reflects the Phase 00 final approval. Owner conditions on residual risks
(THREAT-MODEL §6) are tracked as deployment prerequisites: FDE (RR-3), one operator and individual SSH keys (RR-5),
host swap/hibernation/crash-dump protections before sensitive use (RR-7).

| ID | Risk | P | I | Mitigation | Phase |
|---|---|---|---|---|---|
| R-01 | SonarQube CB: one branch per project | H | M | Ephemeral project per analysis (ADR-007) | 03 |
| R-02 | CB language coverage reduced (26.11 removals; no C/C++/Swift) | H | M | COVERAGE-MATRIX, Semgrep as SAST sentinel, explicit gaps | 03 |
| R-03 | Owner targets (≤ 3 GiB at rest, ≤ 6 GiB analysing, 4 vCPU/8 GiB) may not be met. SonarQube dominates. | M | M | Initial limits ≈ 6.3 GiB, heap tuning, benchmarks PT-01…05. If a target is missed, the owner decides (e.g. lower repo cap, Sonar optional per analysis). | 01, 03, 08 |
| R-04 | `vm.max_map_count` on WSL2/Docker Desktop (persistence unverified) | M | H | Preflight check and documented method (H-07) | 01 |
| R-05 | **Compiled languages unavailable in SonarQube** (Java, C#, VB.NET; Kotlin reduced) | H | M | Explicit UNAVAILABLE/REDUCED, `PARTIAL`, Semgrep coverage. No builds. | 03 |
| R-06 | Legacy Azure DevOps OAuth retired in 2026 | H | M | Entra ID only (ADR-010) | 04 |
| R-07 | Entra: no MSA support. Tenant consent/CA. Third-party policy unclear (H-14) | M | M | PAT fallback, admin guide | 04 |
| R-08 | Entra http loopback redirect needs a manifest edit | H | L | Documented step | 04 |
| R-09 | Entra bearer token for git clone unverified (H-11) | M | M | PAT fallback for the clone | 04 |
| R-10 | GitHub App install per org; fine-grained PAT approval/blocking | M | M | Setup guide, fallback | 04 |
| R-11 | Supply-chain incidents (Trivy 2026) | M | H | ADR-014 | 01, 03 |
| R-12 | Gitleaks maintenance-only | M | L | ADR-019 | 03 |
| R-13 | Semgrep Rules License (internal use only) | L | H | Platform stays internal | 09 |
| R-14 | SonarQube data persists physically on disk after logical deletion (volumes, P-02) | H | M | Logical deletion, autovacuum, `make reset`, FDE recommendation. Residual risk RR-3, accepted on condition of FDE on hosts processing sensitive code. | 03, 07 |
| R-15 | Unmasked secrets in the SonarQube UI | H | M | Warning, 60-minute retention | 03, 06 |
| R-16 | Restart loses in-flight analysis | M | L | Accepted. Startup sweep. | 02 |
| R-17 | `sonar.web.context` (documented) misbehaves behind the proxy (H-01) | L | L | Approved fallback `127.0.0.1:3001` (P-03) | 01 |
| R-18 | Docker Desktop licensing | M | M | Docker Engine in WSL2 supported | 01 |
| R-19 | Trivy DB staleness | M | M | DB age in UI and reports, maintenance window | 03 |
| R-20 | Egress gateway bugs create an egress path, incl. a tunnel surviving window close | M | H | Default deny, invariant tests, ≥ 90 % coverage, ST-NET-01…10 (RR-1 condition: tunnels terminated before `SCANNING`) | 02 |
| R-21 | Tools hang when egress is blocked (H-21) | M | L | Flags + timeouts | 03 |
| R-22 | Repositories > ~1 GiB unsupported (tmpfs) | M | M | Explicit failure reason. Disk mode needs a future ADR. | 03 |
| R-23 | Trivy proxy support unverified (H-06) | M | L | Fallback: DB refreshed at image build | 03 |
| R-24 | WeasyPrint system libraries | M | L | Browser print fallback. *Phase 05:* Pango, HarfBuzz and the one font (DejaVu) are pinned in the backend image (VERSIONS.md, ADR-035 item 10); the HTML and JSON exports do not use them. | 05 |
| R-25 | arm64 availability | M | L | Best effort | 08 |
| R-26 | Windows bind mounts of local directories: performance/permissions (H-18) | M | L | Documentation, limits | 04 |
| R-27 | **Development workstation memory:** the Docker Desktop VM currently has ~4.7 GiB (WSL default, ~9.8 GiB host), below the 6 GiB analysis target | H | M | Phase 01 targets the at-rest budget (≤ 3 GiB), which fits. Before Phase 03 integration runs, the owner raises the WSL `memory` (e.g. 6–7 GB in `.wslconfig`) or benchmarks run on a separate Linux host. *Phase 03:* neither was done (WSL settings are not changed without authorization); PT-02/PT-03 ran on the 4.73 GiB VM and passed (peaks ≤ 3.63 GiB, no OOM kill). Linux benchmark: Phase 08. | 01, 03, 08 |
| R-28 | A 1 GiB snapshot plus tool peaks may not fit the scanner limit (H-24) | M | M | Benchmark PT-03. The owner decides between the repository cap and the scanner limit. *Phase 03:* PT-03 (996 MiB snapshot) peaked at 1,802 of 2,816 MiB in the scanner, 3,626 MiB for the stack, no OOM kill; no change needed. A source-only 1 GiB repository is not measured (Phase 08). | 03, 08 |
| R-29 | The Git URL host allowlist (P-01) restricts Q-03 to operator-approved hosts | H | L | Clear error `EGRESS_HOST_NOT_ALLOWED`. Documented configuration. | 04 |

## 4. Change control

Changes to Approved decisions need a new ADR and owner approval. New requirements get new IDs (never reused). The
roadmap is updated at each gate.
