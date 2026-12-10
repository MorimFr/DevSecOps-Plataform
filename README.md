# DevSecOps Platform

A private, lightweight, modular, **self-hosted** and **Docker-first** platform that runs security and code-quality
analyses on demand and consolidates the results of several tools in one web interface.

> **Status: Phase 06 — Frontend & UX in progress** (branch `feat/phase-06-frontend-ux`) since 2026-12-10, after the
> owner approved the Phase 05 gate (2026-12-09) and merged PR #2. **Phases 00–05 are approved**
> ([Phase 05 report](docs/reviews/PHASE-05-IMPLEMENTATION-REPORT.md)): result queries and the JSON, HTML and PDF
> exports (report schema v1) are available through the API, and ZIP upload, Git URL and local directories work end to
> end through it. GitHub and Azure DevOps sign-in are implemented and tested against fakes and the real MSAL library,
> but **not yet validated with real registrations** (owner action, RUNBOOK §9.5–9.6). ADR-030 (option C: SonarJS off,
> reported) and ADR-031…035 approved; RR-9, RR-11 and RR-12 accepted with their conditions; RR-10 is not accepted as
> it is: ADR-035 options 2, 3 and 5 are to be implemented in Phase 07 with their own ADR and tests, not applied yet.
> The web UI is being built in this phase.

## What it does

- Imports source code from **GitHub**, **Azure DevOps** (Microsoft Entra ID), a **Git URL** (public or private), an
  authorized **local directory**, or a **ZIP upload**.
- Runs **SonarQube Community Build** (via SonarScanner), **Semgrep CE**, **Trivy**, **Gitleaks** and **Checkov**
  sequentially, with per-tool status, cancellation and failure isolation.
- Classifies every analysis honestly as `COMPLETED`, `PARTIAL`, `FAILED` or `CANCELLED`, and shows a **coverage report**
  per language and tool. A limited analysis is never presented as a complete one.
- Normalizes and **deduplicates** findings. Consolidated and per-tool views, plus read-only access to the native
  SonarQube UI.
- Exports **PDF**, **HTML** and **JSON**.
- Keeps **nothing permanently**: source code and raw results live in memory (tmpfs). Results are purged 60 minutes
  after completion or immediately via **Discard Analysis**.
- No administrative login. Authentication only reaches private repositories, and provider tokens stay in memory.

## Architecture at a glance

```
127.0.0.1:3000 ─► frontend (nginx + React) ─┬─► backend (FastAPI, in-memory, egress gateway) ─► scanner (tools, tmpfs, no internet route)
                                             └─► sonarqube (Community Build) ─► postgres (SonarQube only)
```

Five containers on Docker Compose. No application database, no Docker socket. The scanner has no direct network route
out: outbound traffic goes only through short, purpose-bound windows of the backend's egress gateway. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

| Document | Purpose |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Containers, networks, storage, lifecycle and states, technology and licence validation |
| [docs/COVERAGE-MATRIX.md](docs/COVERAGE-MATRIX.md) | What each tool can and cannot analyse under the no-build, offline constraints |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Requirements with measurable acceptance criteria, approved decisions |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phases, milestones, risk register |
| [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md) | Per-phase tasks, tests and acceptance criteria. Hypotheses register |
| [docs/SECURITY.md](docs/SECURITY.md) | Security controls, data lifecycle (logical vs physical deletion) |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | STRIDE threats, threat → control → test traceability, residual risks |
| [docs/TESTING-STRATEGY.md](docs/TESTING-STRATEGY.md) | Test levels, security test catalogue, quality gates |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture Decision Records |
| [docs/reviews/PHASE-00-FINAL-REVIEW.md](docs/reviews/PHASE-00-FINAL-REVIEW.md) | Phase 00 final review and GO/NO-GO recommendation |
| [docs/reviews/PHASE-01-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-01-IMPLEMENTATION-REPORT.md) | Phase 01 implementation report, evidence and measurements |
| [docs/reviews/PHASE-02-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-02-IMPLEMENTATION-REPORT.md) | Phase 02 implementation report: corrections 1.1–1.5, scan engine, gateway, evidence |
| [docs/reviews/PHASE-03-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-03-IMPLEMENTATION-REPORT.md) | Phase 03 implementation report: five tools, normalization, coverage, evidence, GO/NO-GO |
| [docs/reviews/PHASE-04-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-04-IMPLEMENTATION-REPORT.md) | Phase 04 implementation report: sessions, GitHub, Azure DevOps (Entra), Git URL, local directories, ZIP, evidence, GO/NO-GO |
| [docs/reviews/PHASE-05-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-05-IMPLEMENTATION-REPORT.md) | Phase 05 implementation report: result API, JSON/HTML/PDF exports, PDF child, evidence, GO/NO-GO |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Installation and operation (draft) |
| [VERSIONS.md](VERSIONS.md) | Pinned versions and digests |
| [CLAUDE.md](CLAUDE.md) | Working rules for AI-assisted development |

## Host requirements

- Docker Engine **≥ 26.0** + Compose v2 (Linux or WSL2), or Docker Desktop **within its licence terms**.
- Memory: the stack targets **≤ 3 GiB at rest** and **≤ 6 GiB during an analysis**, with future deployability on a
  **4 vCPU / 8 GiB** host. These are targets, to be validated by benchmarks during implementation (ARCHITECTURE §12).
  On Windows, give the WSL2 VM enough `memory` for the analysis target.
- Repositories up to **1 GiB** in the MVP.
- SonarQube kernel settings: `vm.max_map_count ≥ 524288`, `fs.file-max ≥ 131072`.
- Linux kernel **≥ 6.12 with Landlock ABI ≥ 6** available to containers (tool isolation, ADR-029). Docker
  Desktop's WSL2 kernel qualifies. Below it the platform refuses every analysis; `make preflight` checks it.
- ~15 GiB free disk.

## Quick start (Phase 05: five real tools, ZIP, Git URL and local sources, reports through the API)

Sources (RUNBOOK §9): ZIP upload (`POST /api/uploads`), HTTPS Git URL on the `DSP_EGRESS_GIT_HOSTS` allowlist,
read-only local directories declared in `deploy/compose.local-sources.yaml`, and GitHub / Azure DevOps once their
registrations exist (client ID in the environment, client secret in `deploy/secrets/`). Results of a terminal
analysis (ADR-035): `GET /api/analyses/{id}/summary`, `.../findings`, `.../tools/{tool}`, and the exports
`.../export/{json|html|pdf}?lang=en|pt-BR`, built on request, streamed and never written to a file; the report
schema is at `GET /api/report-schema/v1`. The UI arrives in Phase 06.

```bash
make preflight   # read-only checks: Docker version, kernel settings, Landlock ABI, memory, port
make up          # secrets (first run), build, start, wait for the verified SonarQube gate → http://127.0.0.1:3000
                 #   SonarQube (read-only, its own origin): http://sonar.localhost:3000/sonarqube/
make check       # static checks, unit tests and coverage floors (in containers)
make test-sec    # hardening, network isolation, internal identity and swap checks
make up-test && make test-int   # test overlay + engine and report integration checks (fake tools)
make test-tools  # the five real tools on synthetic repositories; updates the Trivy DB through the gateway
make test-sources               # sessions, OAuth endpoints, ZIP, local and Git URL sources (NETWORK=0: no clone)
make test-perf   # PT-02b/PT-03 memory peaks (~50k-line and ~1 GiB generated repositories)
make test-browser               # SonarQube origin separation in the installed browsers (H-27/H-29)
make down        # stop (data kept); `make reset` removes the dsp project's data
```

The Trivy vulnerability DB is not in the image: it is fetched by the maintenance action
(`POST /api/maintenance/vulnerability-db`, run by `make test-tools`) through a short gateway window, and its date
and age are shown with every Trivy result.

Without `make` (e.g. Git Bash on Windows): `bash deploy/scripts/up.sh`. Details: [docs/RUNBOOK.md](docs/RUNBOOK.md).

**Project CI** ([ADR-034](docs/DECISIONS.md)): every pull request runs `make check` and a Gitleaks scan of the git
history on GitHub Actions. The heavy groups (`sec`, `int`, `tools`, `sources`, `gate`) run by manual dispatch of
`heavy-tests.yml`. `test-browser` and `test-perf` stay local. CI validates this repository only. It never analyses
user code.

## Remote use

VPS and Azure (Linux VM) deployments expose **only SSH**. Users reach the UI through an SSH tunnel
(`ssh -N -L 3000:127.0.0.1:3000 user@host`); the same forward serves `http://sonar.localhost:3000/sonarqube/`.
The application has no login of its own. See
[docs/SECURITY.md §12](docs/SECURITY.md).

## Licence

Proprietary. All rights reserved. Private project. Third-party components keep their own licences (see
[docs/ARCHITECTURE.md §14](docs/ARCHITECTURE.md)). Semgrep-maintained rules are licensed for **internal business use
only**.
