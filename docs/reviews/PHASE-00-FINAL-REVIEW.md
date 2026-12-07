# Phase 00 — Final Review

> Date: 2026-12-07. Scope: architecture review and the mandatory adjustments requested by the owner before Phase 01.
> Nothing has been implemented. All controls are **designed, not validated**.
>
> **Revision 2 (2026-12-07):** the owner decided P-01…P-05 ("Final Decisions & Phase 01 Authorization"). The outcomes are in
> §11, the technical-blocker check is in §12, and §6, §7, §9 and §10 are updated. Text in §1–§5 describes the review
> as delivered; where P-02 changed it, a note says so.
>
> **Revision 3 — final approval (2026-12-07):** the owner **approved Phase 00**, recorded a decision for each residual
> risk (§6, §13) and **authorised Phase 01 — Docker Foundation**.

## 1. Executive summary

The owner approved the architecture, stack and functional requirements, subject to six mandatory corrections. The
corrections are now in all documents, and the eight former open questions (Q-01…Q-08) are recorded as decisions.
Official documentation was re-checked for every disputed technical claim. Each claim is now marked
**[Confirmed]** or **[Hypothesis H-xx]**, with a fallback for every hypothesis.

Main outcomes:
- **Storage:** untrusted data (source, uploads, raw output) moves to **tmpfs**, with swap access denied per container.
  There is no shared volume any more. *(Revised by P-02: SonarQube/PostgreSQL use named volumes with logical deletion
  and documented remanence. The tmpfs option for them is withdrawn.)*
- **Network:** the scanner loses its internet route entirely. Outbound traffic goes only through a **default-deny
  egress gateway** in the backend, which opens time-boxed windows for acquisition and DB updates. This adds no container,
  socket or privilege, but it is a new internal function and **needs approval** (ADR-021).
- **Compiled languages:** the `sonar.java.binaries` workaround is removed. Java, C# and VB.NET are reported as
  unavailable in SonarQube. Kotlin is reported as reduced. A full **coverage matrix** drives an honest
  `COMPLETED`/`PARTIAL` classification.
- **Azure DevOps:** least privilege confirmed as `vso.profile` + `vso.code`. The `http://127.0.0.1` redirect is
  possible only through a manifest edit. MSA users are not supported. A PAT fallback is kept.
- **CSRF:** a route-class policy fixes the multipart upload conflict and specifies the treatment of OAuth callbacks.
- **States:** one canonical state model and classification algorithm, used across all documents.
- **Q-01 is feasible:** anonymous read-only access works for **public** projects with forced authentication off.
  Community Build 26.10 removed the "Anyone" group, so anonymous users cannot run analyses.

**Recommendation (revision 2): GO for Phase 01, conditional** on the owner's per-risk decisions on RR-1…RR-8 and the
owner's final confirmation (§10). P-01, P-02, P-03 and P-05 are decided (§11). There is no hard technical blocker
(§12).

## 2. Problems identified

| # | Problem | Severity | Where |
|---|---|---|---|
| 1 | The workspace was a disk-backed named volume, and a shared `intake/` volume between backend and scanner left uploads on disk | High | ARCHITECTURE §3.3 (old) |
| 2 | The scanner sat on an internet-routed network. Isolation relied on application-level SSRF checks and telemetry flags | High | ARCHITECTURE §3.2, SECURITY §11 (old) |
| 3 | `sonar.java.binaries` pointed to an empty directory. That is undocumented and would present Java analysis as done when it was not. The official docs require compiled classes and say the analysis fails otherwise. | High | ARCHITECTURE §7 (old), R-05 |
| 4 | C#/VB.NET were assumed to run through the SonarScanner CLI. The official docs say the CLI does not support them. | High | ARCHITECTURE §7 (old) |
| 5 | The `PARTIAL` definition included **skipped** tools, and acquisition failure versus "all tools failed" was ambiguous. States were spread across documents. | High | ARCHITECTURE §5.1 (old), FR-ANL-07/08 (old) |
| 6 | CSRF required `application/json` on every write, which is incompatible with the multipart upload. OAuth callback treatment was underspecified. | Medium | SECURITY §6 (old) |
| 7 | ADR-008 option 1 granted *Browse* to the "Anyone" group on private projects. That is impossible since CB 26.10 (the group was removed), and project visibility "private" contradicted anonymous browsing. | Medium | ADR-007/008 (old) |
| 8 | A global SonarQube analysis token gave a larger blast radius than needed. Project analysis tokens exist in CB. | Medium | SECURITY §4 (old) |
| 9 | The Entra scope string (`/vso.code` only) was unverified. Listing organizations and projects needs `vso.profile`. The redirect for `127.0.0.1` was not settled. | Medium | ADR-010 (old) |
| 10 | GitHub PKCE support was unverified. | Low | ADR-009 (old) |
| 11 | Trivy `pom.xml` resolution needs Maven repository access. With offline scanning, results are silently incomplete. | Medium | Not documented (old) |
| 12 | Checkov Helm/Kustomize render templates through external binaries and fetch remote dependencies by default. | Medium | Not documented (old) |
| 13 | Logs, swap, WAL and Elasticsearch remanence were only partially covered. Logical deletion and physical erasure were not distinguished. | Medium | SECURITY §9 (old) |
| 14 | The required Docker version was missing: the internal-network DNS isolation fix (CVE-2024-29018) needs Engine ≥ 26. | Medium | — |
| 15 | The resource budget ignored tmpfs memory accounting. Windows/WSL memory defaults were not considered. | Medium | ARCHITECTURE §11 (old) |
| 16 | `sonar.web.context` was assumed. It is not described in the Community Build docs consulted. | Medium | ARCHITECTURE §8 (old) |
| 17 | Some acceptance criteria were not measurable ("works", "documented") and had no test IDs. The threat → test mapping was implicit. | Medium | IMPLEMENTATION-PLAN, THREAT-MODEL (old) |
| 18 | Remote access options were left open with HTTPS redirect URIs. Q-04 settled it: SSH tunnel. | Low | ADR-015 (old) |
| 19 | Unnecessary complexity: `http.curloptResolve` pinning, device flow option, SARIF export mention, identity-aware proxy options for v1. | Low | Various (old) |

## 3. Corrections made

| Correction (owner item) | Change | Documents |
|---|---|---|
| 1.1 Storage/privacy *(revised by P-02, see §11)* | Scanner workspace on tmpfs (1.5 GiB; now initial 1280 MiB). No backend↔scanner volume (upload streamed). `memswap_limit == mem_limit` on data-bearing containers. Capacity rule (≈ 1 GiB of source, failure otherwise). SonarQube/PostgreSQL tmpfs target + disk fallback. Immediate wipe on cancel/failure. Logical vs physical deletion table including logs, swap (incl. WSL2), WAL, Elasticsearch, Docker log storage, hibernation and crash dumps. | ADR-022, ARCHITECTURE §3.3/§5.5/§12, SECURITY §7/§9, FR-RET-05/07 |
| 1.2 Egress | Scanner only on internal `core` (no route, no external DNS with Engine ≥ 26). Default-deny CONNECT gateway in the backend with acquisition and maintenance windows, IP pinning, SSRF classes, and the "no window during scanning" invariant. Six options evaluated. Telemetry flags demoted to defence in depth. Residual risks documented. | ADR-021, ARCHITECTURE §9, SECURITY §5.5/§11, T-22/T-23, ST-NET-* |
| 1.3 Compiled languages | Removed the empty-binaries workaround. Java excluded via `sonar.exclusions` (as the official error message suggests) and reported UNAVAILABLE. C#/VB.NET UNAVAILABLE. Kotlin REDUCED. New COVERAGE-MATRIX (languages, IaC, SCA, secrets) with a responsibility model. "Not a certification" statement. | ADR-023, COVERAGE-MATRIX, ARCHITECTURE §7, FR-COV-* |
| 1.4 Azure DevOps | Least privilege `vso.profile` + `vso.code` (confirmed per REST scopes), `.default` of a restricted registration, Web platform + PKCE (MSAL), manifest edit for `http://127.0.0.1`, MSA/Server limitations, policy ambiguity flagged, PAT `Code (Read)` fallback, memory-only tokens. | ADR-010, ARCHITECTURE §10 |
| 1.5 CSRF/upload | Route-class policy: JSON writes; multipart exception only for `POST /api/uploads`, still requiring the custom header, Origin and Sec-Fetch-Site; OAuth callbacks protected by state/PKCE/session binding; side-effect-free GETs; JSON login initiation. | ADR-024, SECURITY §6, ST-WEB-01…08 |
| 1.6 Classification | Canonical analysis states, tool statuses and algorithm. `NOT_SELECTED`/`NOT_APPLICABLE` never cause `PARTIAL`. `LIMITED` status for incomplete coverage. Findings ≠ failure. | ARCHITECTURE §5.1, ADR-023, FR-ANL-04/07/08/13, FT-CLS-* |
| Q-01…Q-08 | Recorded as decisions. Q-01 validated against CB docs and implemented as public `dsp-*` projects + forced authentication off. | REQUIREMENTS §8, ADR-007/008/015 |
| Consistency | Unified states. Container responsibility table with "must never". Measurable acceptance criteria. Threat → control → test table. Hypotheses register with fallbacks. Deployment feasibility matrix (Windows/Docker Desktop, WSL2 Engine, Linux, VPS, Azure). | All |
| Simplification | Removed `http.curloptResolve` (the gateway pins IPs), the device-flow option, the SARIF mention, the identity-proxy options for v1 and the shared volume. Parallel executor stays interface-only. | ARCHITECTURE, ADRs |

## 4. ADRs approved or updated

| ADR | Status | Change |
|---|---|---|
| ADR-003, ADR-004 | Approved | Clarified worker endpoints and credential handling |
| ADR-007 | Updated, Approved via Q-01 | Public-within-instance projects, project analysis token |
| ADR-008 | Updated, Approved (Q-01) | Validated mechanism (CB 26.10 Anyone removal) |
| ADR-009 | Updated, Approved | PKCE S256 confirmed, callback rules, PAT policies |
| ADR-010 | Updated, Approved | Least-privilege scopes, `.default`, manifest redirect, limitations |
| ADR-012 | Approved, fallback approved (P-03) | `/sonarqube` via the documented `sonar.web.context`. Port 3001 only if H-01 fails |
| ADR-013 | Updated, Approved | DB updates via maintenance window, build-time fallback |
| ADR-015 | Updated, Approved (Q-04) | SSH tunnel |
| ADR-016, ADR-017 | Updated, Approved | Engine ≥ 26, WSL notes. Immediate wipe on cancel/failure |
| **ADR-021** | **New, Approved with conditions (P-01)** | Scanner network isolation + egress gateway |
| **ADR-022** | **New, Approved as revised (P-02)** | Scanner tmpfs; SonarQube/PostgreSQL named volumes; resource targets |
| **ADR-023** | **New, Approved (limitations accepted, P-05)** | Classification and coverage model |
| **ADR-024** | **New, Approved** | Request-type and CSRF policy |

## 5. Official references used

Full list with URLs: [ARCHITECTURE.md §14.1](../ARCHITECTURE.md). Key sources for this review:

- **SonarQube Community Build docs:**
  - Java (compiled classes required, failure message): https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/java
  - Kotlin, C# ("The SonarScanner CLI does not support C# or VB.NET analysis"), VB.NET, Go, Python, JS/TS, PHP pages (§14.1)
  - Languages overview (CB column, 26.11 removals)
  - User accounts (anonymous browse of public projects, Anyone removed in 26.10, anonymous endpoint list): https://docs.sonarsource.com/sonarqube-community-build/instance-administration/security/user-accounts
  - Project permissions (public/private): https://docs.sonarsource.com/sonarqube-community-build/project-administration/setting-project-permissions
  - Tokens (project analysis token): https://docs.sonarsource.com/sonarqube-community-build/user-guide/managing-tokens
- **Microsoft:**
  - Entra OAuth for Azure DevOps (resource ID, `.default`, MSA limitation): https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/entra-oauth
  - Scopes table: https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/oauth
  - REST scope sections for Accounts, Profiles, Projects, Repositories, Refs (§14.1)
  - Redirect URI restrictions (http loopback only via manifest; ports ignored for localhost; no `[::1]`): https://learn.microsoft.com/entra/identity-platform/reply-url
  - WSL configuration (swap default 25 %): https://learn.microsoft.com/windows/wsl/wsl-config
- **GitHub:**
  - User access tokens (PKCE S256 strongly recommended; 8 h / 6 months): https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
  - Callback URL rules: https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-user-authorization-callback-url
  - Choosing permissions (Contents for clone): https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app
  - Fine-grained PAT policies (§14.1)
- **Docker:**
  - Compose `internal`: https://docs.docker.com/reference/compose-file/networks/
  - Engine 26.0 (internal-network DNS, CVE-2024-29018): https://docs.docker.com/engine/release-notes/26.0/
  - tmpfs (memory accounting, no sharing, swap): https://docs.docker.com/engine/storage/tmpfs/
  - Memory/swap: https://docs.docker.com/engine/containers/resource_constraints/
- **Trivy:**
  - DB registries: https://trivy.dev/latest/docs/configuration/db/
  - Air-gap hosts: https://trivy.dev/latest/docs/advanced/air-gap/
  - Language files: https://trivy.dev/latest/docs/coverage/language/
  - Java and `pom.xml` network: https://trivy.dev/latest/docs/coverage/language/java/
- **Checkov:**
  - Helm (binary, `--dependency-update`): https://www.checkov.io/7.Scan%20Examples/Helm.html
  - Kustomize (binary, remote resources): https://www.checkov.io/7.Scan%20Examples/Kustomize.html
  - CLI reference (§14.1)
- **Semgrep:** supported languages https://semgrep.dev/docs/supported-languages, metrics, licensing (§14.1)

- **SonarQube system properties** (`sonar.web.context`, confirmed for P-03):
  https://docs.sonarsource.com/sonarqube-community-build/server-installation/system-properties/system-properties

Not confirmed by the documents read, and therefore registered as hypotheses: H-01, H-03…H-25 (IMPLEMENTATION-PLAN;
H-02 withdrawn by P-02).

## 6. Residual risks

Per P-04, each residual risk is assessed individually in [THREAT-MODEL.md §6](../THREAT-MODEL.md), with its
description, probability, impact, mitigation, justification and recommendation. None was accepted automatically; the
owner decided each one on 2026-12-07.
Summary:

| ID | Residual risk | P | I | Recommendation | Owner decision |
|---|---|---|---|---|---|
| RR-1 | Exfiltration to the single allowed host during an acquisition window | L | M | Accept | **Accepted with condition:** every existing gateway tunnel is terminated before scanners start; blocking new `CONNECT`s is not enough |
| RR-2 | SonarQube UI shows unmasked code and secrets | H | M | Accept | **Accepted** |
| RR-3 | SonarQube/PostgreSQL disk remanence after logical deletion (volumes, P-02) | H | M | Accept, on condition of full-disk encryption on the host | **Accepted with condition:** full-disk encryption on hosts processing sensitive code |
| RR-4 | Python cannot scrub memory (tokens, buffers) | L | H | Accept | **Accepted** |
| RR-5 | Single-user trust model (no app login) | M | H | Accept, on condition of one operator and personal SSH keys only | **Accepted with condition:** one operator per installation; individual SSH keys in remote deployments |
| RR-6 | Coverage gaps by design | H | M | Accept (consistent with P-05) | **Accepted** |
| RR-7 | Host swap, hibernation and crash dumps | L | M | Accept | **Accepted with condition:** host swap, hibernation and crash-dump protections applied before use with sensitive data |
| RR-8 | Docker log metadata on disk | M | L | Accept | **Accepted** |

Key project risks (ROADMAP §3): R-03 resource targets, R-05 compiled languages, R-14 SonarQube remanence, R-20 gateway
correctness, R-27 workstation memory, R-28 1 GiB repository fit.

## 7. Decisions still requiring human approval

None for Phase 00. P-01…P-05 are decided (§11) and every residual risk has an owner decision (§6). Items carried into
Phase 01 and later:

| Item | Status |
|---|---|
| Raise the WSL2 VM memory on the development workstation (e.g. 6–7 GB in `.wslconfig`), or provide a Linux host for analysis benchmarks (R-27) | Decide before Phase 03. Host/WSL settings are not changed without authorisation. |
| Docker Desktop use within its licence terms (< 250 employees and < USD 10 M revenue, or a paid subscription), or Docker Engine in WSL2 (R-18) | Owner confirmation (not technical) |
| Owner conditions on RR-1, RR-3, RR-5, RR-7 | Tracked as gateway invariant (RR-1, Phase 02, ST-NET-10) and deployment prerequisites in the RUNBOOK (RR-3/5/7) |

## 8. Requirements compliance checklist (design level)

"Designed" means it is specified in the documents with planned tests. Nothing is implemented or validated yet.

| Requirement / constraint | Status | Reference |
|---|---|---|
| Docker-first, self-hosted, five containers | Designed | ADR-001, ARCHITECTURE §3 |
| Backend without its own database. PostgreSQL only for SonarQube | Designed | ADR-002 |
| No platform admin login | Designed | FR-UI-09 |
| GitHub, Azure DevOps (Entra), Git URL (public/private), Local Directory, ZIP | Designed | FR-SRC-01…05, ADR-009/010 |
| Read-only access. Tokens and sessions only in memory | Designed | FR-SRC-07, NFR-SEC-02 |
| One analysis at a time. Sequential scanners. Prepared for parallelism | Designed | FR-ANL-01…03 |
| Per-scanner progress/status. Cancellation. Failure isolation | Designed | FR-ANL-04…06 |
| Canonical states COMPLETED/PARTIAL/FAILED/CANCELLED | Designed | ARCHITECTURE §5.1, ADR-023 |
| Coverage matrix. No limited analysis shown as complete | Designed | COVERAGE-MATRIX, FR-COV-* |
| No builds or scripts of analysed projects | Designed | NFR-SEC-08, ST-EXEC-* |
| Normalization, deduplication, consolidated and per-tool views | Designed | FR-RES-* |
| Native SonarQube UI, anonymous read-only inside the boundary (Q-01) | Designed. Validated against docs. Endpoints H-09 | ADR-008 |
| PDF/HTML/JSON export | Designed | FR-EXP-* |
| 60-minute retention. Discard. No history | Designed | FR-RET-* |
| tmpfs for untrusted data in the scanner/backend. Cleanup on every exit path | Designed (H-03) | ADR-022 |
| SonarQube/PostgreSQL on volumes, logical deletion, documented remanence (P-02) | Designed. RR-3 decision pending | ADR-022, SECURITY §9 |
| Logical vs physical deletion. Logs/swap/WAL/ES risks | Documented | SECURITY §9 |
| Scanner egress restricted (not via telemetry flags) | Designed. Approved with conditions (P-01). ST-NET-01…10 planned | ADR-021 |
| Resource targets ≤ 3 GiB at rest / ≤ 6 GiB analysing / 4 vCPU-8 GiB / repos ≤ 1 GiB | Targets. Benchmarks PT-01…05 planned | ARCHITECTURE §12 |
| Zip Slip/Bomb, Path Traversal, SSRF, Command Injection, CSRF | Designed | SECURITY §5–6, ST-* |
| Non-root, no socket, no privileged, limits | Designed | SECURITY §3, ST-HARD-01 |
| Telemetry disabled | Designed (flags + isolation) | SECURITY §11 |
| Pinned versions. Controlled updates | Designed | ADR-014 |
| Remote access layer: SSH tunnel (Q-04) | Designed | ADR-015 |
| Premium UI, dark/English default, light/pt-BR optional, Settings, localStorage | Designed | FR-UI-* |
| `127.0.0.1:3000` | Designed (`/sonarqube`; approved fallback 3001 only if H-01 fails, P-03) | ADR-012 |
| Excluded technologies not used. No mandatory paid services | Compliant | REQUIREMENTS §5, ADR-016 |
| Private, proprietary. Semgrep rules internal use | Compliant | ARCHITECTURE §14 |
| Windows/Docker Desktop/WSL2, Linux, VPS, Azure feasibility | Assessed (H-03/04/07/18) | ARCHITECTURE §13 |

## 9. Phase 00 acceptance criteria

| # | Criterion | Status |
|---|---|---|
| 1 | All ten original documents updated and consistent, plus COVERAGE-MATRIX and this review | Done |
| 2 | Mandatory corrections 1.1–1.6 addressed | Done (1.2 approved with conditions, P-01) |
| 3 | Q-01…Q-08 recorded. Q-01 feasibility validated | Done |
| 4 | Canonical state model used consistently across all documents | Done |
| 5 | Every claim marked Confirmed (with official source) or Hypothesis (with phase and fallback) | Done |
| 6 | Every threat mapped to controls and tests. Every requirement mapped to tests | Done (THREAT-MODEL §5, TESTING-STRATEGY §10) |
| 7 | Measurable acceptance criteria for each phase | Done |
| 8 | No code implemented, no tools installed, no containers started, no commits | Done |
| 9 | Owner decisions P-01, P-02, P-03, P-05 recorded in all documents | Done (§11) |
| 10 | Residual risks RR-1…RR-8 presented individually (P-04) | Done (§6, THREAT-MODEL §6) |
| 11 | Owner decision on each residual risk | Done (2026-12-07, §6) |
| 12 | Technical blockers for Phase 01 assessed | Done (§12): none |
| 13 | Owner's final confirmation (GO) for Phase 01 | Done: **GO authorised** (2026-12-07) |

## 10. Recommendation

**GO for Phase 01 — Docker Foundation**, provided that:
1. the owner records a decision for each of RR-1…RR-8 (§6); and
2. the owner gives the final confirmation.

Until both happen, the status is **NO-GO (waiting)**. This is a process hold, not a technical problem.

Rationale:
- P-01, P-02, P-03 and P-05 are decided and reflected in every document.
- No technical blocker exists for Phase 01 (§12).
- The remaining uncertainties are infrastructure hypotheses (H-01, H-03, H-04, H-07, H-08, H-22, H-23, H-25). Phase 01
  is designed to resolve them first, each with a defined fallback. None of them invalidates the approved architecture.

The recommendation changes to **NO-GO** if:
- the owner rejects a residual risk whose mitigation needs an architectural change (most likely RR-3 or RR-5); that
  change must be agreed first; or
- the owner withdraws or narrows a P-01 condition in a way that the gateway design cannot satisfy.

## 11. Owner decisions (2026-12-07)

| ID | Decision | Applied in |
|---|---|---|
| P-01 | ADR-021 **approved with conditions**: no new container or dependency; not a generic proxy; deny by default with explicitly authorised destinations; closed while the scanner runs tools; negative security and isolation tests. Consequence: Git URL hosts must be on `DSP_EGRESS_GIT_HOSTS` (R-29). | ADR-021, ARCHITECTURE §9, SECURITY §5.5, FR-SRC-03, NFR-SEC-09, ST-NET-08/09, CLAUDE.md |
| P-02 | **Resource targets** ≤ 3 GiB at rest, ≤ 6 GiB during analyses, future 4 vCPU / 8 GiB, repositories ≤ 1 GiB, all validated by benchmarks. No fixed 10 GiB / 16 GiB requirement. Scanner keeps tmpfs with limits and swap protection. SonarQube/PostgreSQL on named volumes, logical deletion, residual persistence documented. | ADR-022, ARCHITECTURE §3.3/§8.3/§12, SECURITY §3/§9, NFR-PERF-*, FR-RET-07, PT-01…05, H-24/H-25 (H-02 withdrawn), README |
| P-03 | `/sonarqube` via the documented `sonar.web.context` is the priority. `127.0.0.1:3001` is approved **only as a fallback**, without bypassing the remote-access protection (loopback only, Host allowlist, SSH tunnel, remote guard). | ADR-012, ARCHITECTURE §8.4, R-17 |
| P-04 | Residual risks presented individually. **Not automatically approved.** Decisions pending. | THREAT-MODEL §6, §6 above |
| P-05 | Coverage limitations accepted. Coverage is never simulated, and incomplete results are never presented as complete. | ADR-023, COVERAGE-MATRIX |

## 12. Technical blockers for Phase 01

**Result: no hard technical blocker.** Checked items:

| Item | Finding | Status |
|---|---|---|
| Docker Engine version (internal-network DNS isolation, CVE-2024-29018, needs ≥ 26.0) | Docker Desktop reports Engine 29.7.2 on the development workstation | OK |
| cgroup v2 / memory limits under WSL2 | Docker Desktop on WSL2 uses cgroup v2. `memswap_limit` behaviour is verified in Phase 01 (ST-DATA-03, H-04) | To verify in Phase 01 (H-04) |
| Memory for Phase 01 | Docker VM has ~4.7 GiB (WSL default on a ~9.8 GiB host). Enough for the at-rest target (≤ 3 GiB) | OK for Phase 01 |
| Memory for analyses (Phase 03+) | ~4.7 GiB is below the 6 GiB analysis target | Not a Phase 01 blocker. Before Phase 03: raise WSL `memory` (e.g. 6–7 GB) or benchmark on a Linux host (R-27) |
| `vm.max_map_count ≥ 524288` | Not checked yet (no commands run that change the system). Checked by `make preflight` | Phase 01 preflight (H-07) |
| Docker Desktop licence | Use must be within its terms, or Docker Engine in WSL2 is used instead | Owner confirmation (§7). Not technical |
| Remaining hypotheses (H-01, H-03, H-04, H-07, H-08, H-22, H-23, H-25) | Each has a defined fallback that keeps the approved architecture | Resolved in Phase 01 |

## 13. Final approval (2026-12-07)

The owner approved Phase 00 and authorised **Phase 01 — Docker Foundation**. Residual-risk decisions:

| ID | Decision | Where the condition is enforced |
|---|---|---|
| RR-1 | Accepted with condition: all existing gateway connections are terminated before scanners start | ADR-021 condition 4, THREAT-MODEL §6, ST-NET-10 (Phase 02) |
| RR-2 | Accepted | — |
| RR-3 | Accepted with condition: full-disk encryption on hosts processing sensitive code | RUNBOOK prerequisites, SECURITY §9 |
| RR-4 | Accepted | — |
| RR-5 | Accepted with condition: one operator per installation, individual SSH keys remotely | RUNBOOK prerequisites, ADR-015 |
| RR-6 | Accepted | — |
| RR-7 | Accepted with condition: host swap, hibernation and crash-dump protections before use with sensitive data | RUNBOOK prerequisites |
| RR-8 | Accepted | — |

**Final status: Phase 00 closed. GO for Phase 01.**
