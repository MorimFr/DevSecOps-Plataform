# CLAUDE.md

Guidance for Claude (and any AI assistant) working in this repository.

## Project

A private, self-hosted, Docker-first DevSecOps platform. It runs SonarQube Community Build, Semgrep CE, Trivy,
Gitleaks and Checkov on demand and consolidates the results in a React UI. Read [README.md](README.md) first, then
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Current phase: 00 — Project Planning (documentation only).** See [docs/ROADMAP.md](docs/ROADMAP.md).

## Process rules (non-negotiable)

1. **Phase gates.** Work only within the current phase's scope ([docs/IMPLEMENTATION-PLAN.md](docs/IMPLEMENTATION-PLAN.md)).
   Never start the next phase without explicit human approval in the conversation.
2. **No commit, push, merge, tag or release** unless the user explicitly asks for that specific action.
3. **Approved decisions are fixed.** Do not change an *Approved* item in [docs/DECISIONS.md](docs/DECISIONS.md) or the
   constraints in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) §5. If a change seems necessary, stop and propose a
   new ADR with a justification.
4. **Do not install tools** on the host unless asked. Everything runs in containers.
5. Keep the docs in sync: a code change that alters behaviour described in `docs/` updates the docs in the same
   change. New decisions get an ADR. New threats go into THREAT-MODEL.md.
6. Reference requirement IDs (`FR-…`, `NFR-…`), threat IDs (`T-…`) and ADR IDs in code comments only where they
   explain *why*, and in PR descriptions.

## Architecture invariants

- Exactly five containers: `frontend`, `backend`, `scanner`, `sonarqube`, `postgres`.
- **Backend has no database.** PostgreSQL belongs to SonarQube only. No SQLite, Redis or Celery. Uvicorn runs **one
  worker**.
- **No Docker socket** anywhere. The backend talks to the scanner over its internal HTTP API.
- Untrusted content (clone, unzip, local copy, tool execution) is handled **only in the scanner**.
- Scanners and providers are adapters. Core, API and UI code must not reference a concrete tool or provider.
- One running analysis at a time. Sequential executor behind an `Executor` interface.
- No permanent history: 60-minute retention after the terminal state, Discard purges immediately, and a startup sweep
  wipes leftovers.
- Only `127.0.0.1:3000` is published.

## Security rules for all code

- Never log, persist or put in URLs/argv: tokens, PATs, cookies, OAuth `code`/`state`, client secrets. Use the
  central redaction logger.
- Subprocesses: argv lists, `shell=False`, validated inputs, `--` before positional paths, process groups,
  timeouts, rlimits, scrubbed env.
- Never execute repository code: no builds, installs, hooks, LFS filters or submodules.
- Tools run with `cwd` outside the repository and with explicit platform config (ADR-018).
- Outbound requests with user-influenced targets go through the SSRF guard (HTTPS only, IP class blocking, IP
  pinning).
- Archives go through the safe extractor only. Never `extractall`.
- Frontend: no `dangerouslySetInnerHTML`, no third-party scripts/fonts/CDNs, strict CSP, and only `theme`/`language`
  in localStorage.
- Treat tool output and provider metadata as untrusted text in every renderer.
- Pin every dependency/image/tool (version + digest/checksum). Never use `latest`. Trivy 0.69.4–0.69.6 are forbidden.
- Never add telemetry or analytics. Disable tool telemetry.
- Do not use AI APIs, paid services, GitHub Actions as the analysis engine, Tailscale, n8n, Kubernetes or
  DefectDojo.

## Conventions (from Phase 01)

- **Python 3.13:** FastAPI, Pydantic v2, type hints everywhere, `mypy --strict` on core packages, Ruff for lint and
  format, pytest. Locked with `uv` (hashes).
- **TypeScript strict:** React, Vite, Tailwind, shadcn/ui, TanStack Query, react-i18next. ESLint and Prettier. Every
  user-facing string goes through i18n (`en` and `pt-BR`).
- Tests accompany every change (see [docs/TESTING-STRATEGY.md](docs/TESTING-STRATEGY.md)). Security controls need
  negative tests.
- Commit messages (when asked to commit): Conventional Commits.

## Commands (planned, available from Phase 01)

```
make bootstrap | up | down | logs | reset | update-db
make lint | test | test-int | test-e2e | test-sec | check
```

## Definition of done (per change)

- Behaviour matches the requirement IDs it claims to implement.
- `make check` is green. Coverage floors are held.
- Security implications considered, and the threat model updated if a data flow changed.
- Docs updated. No secrets, no debug leftovers, no new unpinned dependency.
