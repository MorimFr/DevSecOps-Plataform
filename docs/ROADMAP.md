# Roadmap

> Status: **Phase 00 in review**. Each phase ends with a **gate** that needs explicit human approval before the
> next phase starts. Detailed tasks, tests and acceptance criteria per phase are in
> [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md).

## 1. Phases

| Phase | Name | Goal | Depends on | Key outputs |
|---|---|---|---|---|
| 00 | Project Planning | Approved architecture, requirements, security model and plan | — | The docs in `docs/`, README, CLAUDE.md |
| 01 | Docker Foundation | A hardened five-container stack that starts healthy, with SonarQube bootstrapped and nothing else | 00 | Compose files, Dockerfiles, bootstrap/secrets scripts, health checks, hardening assertions |
| 02 | Scan Engine | Scanner worker API, executor, workspace lifecycle, analysis state machine, retention, cancellation, with a fake adapter | 01 | Engine + backend lifecycle, fully tested without real tools |
| 03 | Scanner Integration | The five tool adapters, normalization, dedup, masking, offline rules/DB | 02 | Adapters with golden-file tests, telemetry and egress verified |
| 04 | Source Providers | GitHub, Azure DevOps, Git URL, local directory, ZIP | 02 (03 for end-to-end) | Providers, OAuth flows, safe acquisition |
| 05 | Reporting Engine | Consolidated/per-tool APIs, JSON/HTML/PDF exports | 03 | Report schema, templates, exports |
| 06 | Frontend & UX | Full UI: wizard, progress, results, exports, settings, i18n, themes | 04, 05 | SPA + design system |
| 07 | Security & Privacy | Hardening pass, threat-model verification, remote access layer, data erasure procedures | 06 | Security test suites green, runbooks |
| 08 | Validation & Testing | E2E, performance, egress audit, accessibility, arm64/WSL2 checks | 07 | Test reports, fixes |
| 09 | Release v1.0.0 | Versioned, documented, reproducible release | 08 | Tagged release, SBOM, operator guide, pt-BR user guide |

## 2. Critical path

```
00 ─► 01 ─► 02 ─┬─► 03 ─┬─► 05 ─┐
                └─► 04 ─┴───────┴─► 06 ─► 07 ─► 08 ─► 09
```

Phases 03 and 04 can overlap once the engine contracts (02) are frozen. Security work is **continuous**: each phase
implements and tests its own controls. Phase 07 is a consolidation and verification pass, not the first time
security is considered.

## 3. Milestones

| Milestone | Definition |
|---|---|
| M1 — Stack up (end of 01) | `docker compose up` → all five services healthy on a clean machine, SonarQube reachable at `127.0.0.1:3000/sonarqube`, hardening assertions pass. |
| M2 — Headless analysis (end of 03) | A ZIP placed in intake can be analysed by all five tools through the API, with normalized, deduplicated results and retention working. |
| M3 — All sources (end of 04) | All five providers feed the engine. Tokens are verified to stay in memory only. |
| M4 — Usable product (end of 06) | The complete user journey works in the UI, both languages and both themes. |
| M5 — Release candidate (end of 08) | All quality gates green, egress audit documented. |
| M6 — v1.0.0 (end of 09) | Release tagged after owner approval. |

## 4. Risk register

Rating: Probability (P) / Impact (I) on a scale of L/M/H.

| ID | Risk | P | I | Mitigation | Owner phase |
|---|---|---|---|---|---|
| R-01 | **SonarQube Community Build analyses only one branch per project** | H | M | Ephemeral project per analysis (ADR-007). | 03 |
| R-02 | **Community Build language coverage shrank** (26.11 removed Ruby/Rust/Scala analyzers and advanced Java/Python reliability rules; no C/C++) | H | M | Semgrep covers part of the gap. Documented coverage matrix in the UI/report. No unmaintained community plugins. | 03 |
| R-03 | **SonarQube footprint** (~2–3 GiB RAM, ES kernel settings) conflicts with "lightweight" | H | M | Tuned heaps, documented host minimums, Sonar adapter optional per analysis. A future "Sonar off" profile is a possibility (would need an ADR). | 01 |
| R-04 | `vm.max_map_count` cannot be set (some hosts, managed container services) | M | H | Target a Linux VM. WSL2 instructions. The ES `mmap`-disable workaround is only for dev, documented as not recommended. | 01 |
| R-05 | **Compiled languages without a build** (Java/Kotlin/C#) give degraded Sonar results (`sonar.java.binaries` workaround) | H | M | Accept and display a "no-build analysis" notice. Never build (security requirement). | 03 |
| R-06 | **Azure DevOps legacy OAuth retired in 2026**, Entra-only path | H | M | Entra ID from day one (ADR-010). | 04 |
| R-07 | Entra apps don't support **MSA-backed ADO orgs**. Tenant admin consent / Conditional Access may block | M | M | PAT fallback. Documentation for tenant admins. | 04 |
| R-08 | Entra **http redirect for 127.0.0.1** may need a manifest edit. A `localhost` vs `127.0.0.1` origin mismatch breaks cookies | M | M | Use `127.0.0.1` consistently. Document the manifest step. Fallback: serve the UI canonically on `localhost:3000` (still bound to 127.0.0.1). | 04 |
| R-09 | GitHub App needs **installation per org** (org owner approval) | M | M | Fine-grained PAT fallback. Clear setup guide. | 04 |
| R-10 | **Trivy supply-chain incident (Mar 2026)**. Future incidents in any tool | M | H | Checksums/digests/signatures, blocked-version list, controlled updates (ADR-014). | 01, 03 |
| R-11 | **Gitleaks in maintenance-only mode** | M | L | Keep for v1.0. Evaluate Betterleaks later (ADR-019). | 03 |
| R-12 | **Semgrep Rules License** restricts use to internal business purposes | L | H (if the business model changes) | Platform stays private/internal. Re-assess before any external offering. | 00, 09 |
| R-13 | Semgrep CE is intra-file only. Fewer findings than commercial tools | H | L | Documented. Accepted. | 03 |
| R-14 | **Physical data erasure not guaranteed** (PostgreSQL MVCC/WAL, ES segments, disk) | H | M | Logical deletion + autovacuum + full-reset procedure + FDE recommendation. Documented (SECURITY §9). | 07 |
| R-15 | SonarQube native UI shows **unmasked secrets** | H | M | Retention ≤ 60 min, UI warning, ADR-008 options. | 03, 06 |
| R-16 | **In-memory state lost on restart** (in-flight analysis lost) | M | L | Accepted by design. Startup sweep. Clear UI message. | 02 |
| R-17 | Tool **telemetry/outbound calls** not fully controllable (Trivy version check reports conflict, Checkov platform calls) | M | M | Flags + no egress for Sonar + egress audit + block lists where possible. | 03, 08 |
| R-18 | **Docker Desktop licensing** for larger organizations | M | M | Docker Engine (Linux/WSL2) supported as a first-class option (ADR-016). | 01 |
| R-19 | Trivy DB staleness in offline-first mode | M | M | DB age shown in the UI and reports, with a warning after 7 days. Documented update command. | 03 |
| R-20 | Scanner egress enables exfiltration if the scanner is compromised | L | H | ADR-018 controls, isolation. Egress proxy as post-1.0 hardening (would need an ADR because it adds a container). | 07 |
| R-21 | DNS rebinding/CSRF against an unauthenticated local service | M | H | Host/Origin checks, custom header (SECURITY §6). | 02, 07 |
| R-22 | Large repositories exceed time/memory budgets | M | M | Limits, timeouts, PARTIAL results, documented sizing. | 08 |
| R-23 | WeasyPrint system dependencies inflate the backend image | M | L | Browser print fallback (ADR-011). | 05 |
| R-24 | arm64 hosts (e.g. Apple Silicon) lack an image or binary for some tool | M | L | amd64 is primary. arm64 best-effort, verified in 08. | 01, 08 |

## 5. Change control

- Changes to an **Approved** decision need a new ADR with justification and owner approval.
- Scope changes go to REQUIREMENTS.md with a new ID. Requirement IDs are never reused.
- The roadmap is updated at each gate with the actual outcome.
