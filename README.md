# DevSecOps Platform

A private, lightweight, modular, **self-hosted** and **Docker-first** platform that runs security and code-quality
analyses on demand and consolidates the results of several tools in one web interface.

> **Status: Phase 01 — Docker Foundation implemented, awaiting owner review** (branch
> `feat/phase-01-docker-foundation`). The five-container stack, networks, hardening and SonarQube bootstrap run; there
> are no analysis features yet. See [docs/reviews/PHASE-01-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-01-IMPLEMENTATION-REPORT.md).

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
- ~15 GiB free disk.

## Quick start (Phase 01: infrastructure only)

```bash
make preflight   # read-only checks: Docker version, kernel settings, memory, port
make up          # secrets (first run), build, ordered start, SonarQube bootstrap → http://127.0.0.1:3000
make test-sec    # hardening, network isolation and swap checks
make down        # stop (data kept); `make reset` removes the dsp project's data
```

Without `make` (e.g. Git Bash on Windows): `bash deploy/scripts/up.sh`. Details: [docs/RUNBOOK.md](docs/RUNBOOK.md).

## Remote use

VPS and Azure (Linux VM) deployments expose **only SSH**. Users reach the UI through an SSH tunnel
(`ssh -N -L 3000:127.0.0.1:3000 user@host`). The application has no login of its own. See
[docs/SECURITY.md §12](docs/SECURITY.md).

## Licence

Proprietary. All rights reserved. Private project. Third-party components keep their own licences (see
[docs/ARCHITECTURE.md §14](docs/ARCHITECTURE.md)). Semgrep-maintained rules are licensed for **internal business use
only**.
