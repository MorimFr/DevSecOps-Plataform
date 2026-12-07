# DevSecOps Platform

A private, lightweight, modular, **self-hosted** and **Docker-first** platform that runs security and code-quality
analyses on demand and brings the results of several tools together in one web interface.

> **Status: Phase 00 — Project Planning.** This repository contains documentation only. No application code exists
> yet. Implementation starts after the Phase 00 gate is approved.

## What it does

- Imports source code from **GitHub**, **Azure DevOps** (Microsoft Entra ID), a **Git URL**, an authorized **local
  directory** or a **ZIP upload**.
- Runs **SonarQube Community Build** (via SonarScanner), **Semgrep CE**, **Trivy**, **Gitleaks** and **Checkov**
  sequentially, with per-tool progress, cancellation and failure isolation (partial reports are labelled as such).
- Normalizes and **deduplicates** findings into a consolidated view, alongside a per-tool view and a link to the native
  SonarQube UI.
- Exports reports as **PDF**, **HTML** and **JSON**.
- Keeps **nothing permanently**: results are purged 60 minutes after completion, or immediately via **Discard
  Analysis**.
- No administrative login. Authentication is only used to reach private repositories, and provider tokens stay in
  memory.

## Architecture at a glance

```
127.0.0.1:3000 ─► frontend (nginx + React SPA) ─┬─► backend (FastAPI, in-memory state) ─► scanner (engine + tools)
                                                └─► sonarqube (Community Build) ─► postgres (SonarQube only)
```

Five containers orchestrated by Docker Compose. There is no application database and no Docker socket. All
containers are non-root with segmented networks. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

| Document | Purpose |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Containers, components, data flows, technology & licence validation |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | Functional and non-functional requirements, constraints, open questions |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phases, milestones, risk register |
| [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md) | Per-phase objectives, tasks, deliverables, tests, acceptance criteria |
| [docs/SECURITY.md](docs/SECURITY.md) | Security controls and data lifecycle |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | STRIDE threat model and residual risks |
| [docs/TESTING-STRATEGY.md](docs/TESTING-STRATEGY.md) | Test levels, security test catalogue, quality gates |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture Decision Records |
| [CLAUDE.md](CLAUDE.md) | Working rules for AI-assisted development in this repository |

## Requirements (planned)

- Docker Engine + Docker Compose v2 (Linux or WSL2), or Docker Desktop **within its licence terms**.
- Host kernel settings for SonarQube's embedded Elasticsearch: `vm.max_map_count ≥ 524288`, `fs.file-max ≥ 131072`.
- Recommended host: 4 vCPU / 8 GiB RAM minimum (16 GiB comfortable), 20 GiB free disk.

## Quick start (planned, Phase 01+)

```bash
make bootstrap   # generate local secrets, preflight checks
make up          # start the stack
# open http://127.0.0.1:3000
```

## Remote deployment

Running on a VPS or Azure requires an **access-control layer** in front of the platform (for example an SSH tunnel,
a VPN, or an identity-aware reverse proxy). The application deliberately has no login of its own. See
[docs/SECURITY.md §12](docs/SECURITY.md).

## Licence

Proprietary. All rights reserved. This is a private project.
Third-party components keep their own licences (see [docs/ARCHITECTURE.md §13](docs/ARCHITECTURE.md)). Note in
particular that Semgrep-maintained rules are licensed for **internal business use only**.
