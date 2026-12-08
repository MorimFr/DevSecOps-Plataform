# CLAUDE.md

Guidance for Claude (and any AI assistant) working in this repository.

## Project

A private, self-hosted, Docker-first DevSecOps platform. It runs SonarQube Community Build, Semgrep CE, Trivy, Gitleaks
and Checkov on demand and consolidates the results in a React UI. Read [README.md](README.md), then
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/COVERAGE-MATRIX.md](docs/COVERAGE-MATRIX.md).

**Current phase: 02 — Scan Engine** (Phase 01 gate approved 2026-12-07 with ADR-025/026 and F-05; Phase 02 implemented;
final review: ADR-027 and ADR-028 option C approved, ADR-029 proposed; awaiting the owner's gate decision). See [docs/reviews/PHASE-02-IMPLEMENTATION-REPORT.md](docs/reviews/PHASE-02-IMPLEMENTATION-REPORT.md)
and [docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md).

## Process rules (non-negotiable)

1. **Phase gates.** Work only within the current phase ([docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md)).
   Never start the next phase without explicit human approval in the conversation.
2. **No commit, push, merge, tag or release** unless the user explicitly asks for that specific action.
3. **Do not install tools or start containers** unless the current phase and the user allow it.
4. **Approved decisions are fixed.** Do not change Approved ADRs ([docs/DECISIONS.md](docs/DECISIONS.md)) or the
   constraints in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) §5. Propose a new ADR with a justification instead. New
   components or dependencies need approval.
5. **Never claim a security control is validated** unless it is implemented and its tests pass. Mark unproven
   statements as hypotheses (`H-xx`, register in IMPLEMENTATION-PLAN.md).
6. Validate technical claims against official documentation, and cite it.
7. Keep docs in sync with behaviour. New decisions → ADR. New data flows → THREAT-MODEL.md (with control and test
   mapping).

## Architecture invariants

- Exactly five containers: `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`.
- Internal listeners authorize by network identity (TCP peer vs Docker DNS), never by headers (ADR-027). The scanner
  holds only the worker-secret verifier. nginx listens only on its `public` address.
- SonarQube's native UI has its own origin, `http://sonar.localhost:<port>/sonarqube/`, on the same published port
  (ADR-028 option C). The platform origin never proxies SonarQube (it redirects) and the SonarQube origin never serves
  the platform API; the backend accepts only the platform's Host/Origin. SonarQube is served only while the backend's
  gate is open and no cleanup is pending (fail closed); the proxy is GET/HEAD only, credential-free, without CORS.
- Tool processes run under a Landlock ruleset (ADR-029, proposed): never weaken it, never run a tool unconfined.
- Cleanups are confirmed, never assumed: SonarQube deletions by search, workspace wipes by `lexists`; an unconfirmed
  cleanup is reported (`PENDING`/`FAILED`) and retried. The egress gateway is closed only when every tunnel is
  confirmed closed.
- Backend has **no database**. PostgreSQL is SonarQube's only. No SQLite, Redis or Celery. Uvicorn runs **one worker**.
- **No Docker socket, no privileged containers.** The backend talks to the scanner through its internal HTTP API.
- Untrusted content (clone, unzip, copy, tool runs) is handled **only in the scanner**.
- The **scanner is attached only to the internal `core` network**. Outbound traffic goes only through the backend's
  egress gateway windows (acquisition, DB maintenance). Never during `SCANNING`/`FINALIZING` (ADR-021).
- The egress gateway is **not a generic proxy**: `CONNECT`-only, scanner-only, deny by default, explicit allowlists
  (`DSP_EGRESS_GIT_HOSTS`, fixed Trivy registries), Python standard library only.
  Closing a window terminates every open tunnel before scanners start (RR-1). Negative tests ST-NET-01…10.
- In the scanner and backend, source code, uploads and raw tool output live in **tmpfs** only, with
  `memswap_limit == mem_limit` (ADR-022). SonarQube and PostgreSQL use named volumes. Temporary Sonar projects are
  deleted logically, and physical remanence is a documented residual risk (RR-3). Never claim physical erasure.
- Resource targets (not yet validated): ≤ 3 GiB at rest, ≤ 6 GiB during an analysis, 4 vCPU / 8 GiB host, repos
  ≤ 1 GiB (ARCHITECTURE §12).
- SonarQube is served at `/sonarqube` (`sonar.web.context`) on the `sonar.localhost` host. The `127.0.0.1:3001`
  fallback applies only if H-01 fails (ADR-012) or H-29 fails (ADR-028 option B).
- One active analysis. Sequential executor behind an `Executor` interface.
- Canonical states and classification are defined in ARCHITECTURE §5.1 (ADR-023): `COMPLETED`, `PARTIAL`, `FAILED`,
  `CANCELLED`. Tool statuses: `NOT_SELECTED`, `NOT_APPLICABLE`, `PENDING`, `RUNNING`, `SUCCEEDED`, `LIMITED`, `FAILED`,
  `TIMED_OUT`, `CANCELLED`. Findings are never failures.
- Never present a limited analysis as complete: the coverage report and limitations always accompany results.
- No permanent history: 60-minute retention, Discard, immediate wipe on cancel/failure, startup sweep.
- Only `127.0.0.1:3000` is published. Remote access via SSH tunnel only (ADR-015).

## Security rules for all code

- Never log, persist or put in URLs/argv: tokens, PATs, cookies, OAuth `code`/`state`, client secrets. Use the central
  redaction logger. Never log source code, snippets or finding text.
- Request guards per ADR-024: JSON writes with the custom header and Origin checks. The multipart exception applies
  only to `POST /api/uploads`, which still needs the custom header and Origin. OAuth callbacks are protected by
  `state` + PKCE + session binding. GETs have no side effects.
- Subprocesses: argv lists, `shell=False`, validated inputs, `--` before positional paths, process groups, timeouts,
  rlimits, scrubbed environment.
- **Never execute repository code**: no builds, installs, hooks, LFS, submodules, Helm/Kustomize rendering, CDK
  synthesis or Terraform module downloads. **No `sonar.java.binaries` workarounds.**
- Tools run with `cwd` outside the repository and explicit platform config (ADR-018).
- Archives go through the safe extractor only.
- Frontend: no `dangerouslySetInnerHTML`, no third-party assets, strict CSP. `localStorage` holds only `theme` and
  `language`.
- Pin everything (version + digest/checksum). Never use `latest`. Trivy 0.69.4–0.69.6 are forbidden.
- No telemetry or analytics. Not used: AI APIs, paid services, GitHub Actions as the analysis engine, Tailscale, n8n,
  Kubernetes, DefectDojo.

## Conventions (from Phase 01)

- **Python 3.13:** FastAPI, Pydantic v2, type hints, `mypy --strict` on core packages, Ruff, pytest, `uv` with hashes.
- **TypeScript strict:** React, Vite, Tailwind CSS, shadcn/ui, TanStack Query, react-i18next (`en`, `pt-BR`), ESLint,
  Prettier.
- Tests accompany every change ([docs/TESTING-STRATEGY.md](docs/TESTING-STRATEGY.md)). Security controls need negative
  tests with their `ST-*` IDs.
- Technical documentation in English. User guide also in pt-BR at release.
- Commit messages (only when asked to commit): Conventional Commits.

## Commands (planned, from Phase 01)

```
make preflight | bootstrap | up | down | logs | reset | update-db
make lint | test | test-int | test-e2e | test-sec | check
```

## Definition of done

- Behaviour matches the claimed requirement IDs. `make check` green. Coverage floors held.
- Threat model and docs updated if a data flow or behaviour changed.
- No secrets, no unpinned dependency, no unverified "validated" claim.
