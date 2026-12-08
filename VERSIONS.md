# Versions and pins

> Phase 01 — Docker Foundation (2026-12-07). ADR-014: every image is referenced as `name:tag@sha256:digest`
> (multi-arch index digest), Python dependencies are hash-locked, npm dependencies are locked with integrity hashes.
> Never use `latest`. Updates are a manual, reviewed procedure: change the pin here and in the referencing file, then
> run `make check` and the Phase 01 validation.

## Runtime images

| Component | Image | Digest (index) | Referenced in | Notes |
|---|---|---|---|---|
| SonarQube Community Build | `sonarqube:26.12.0.136340-community` | `sha256:94ee8e7807f7eabc591eb00000a71d6d4e13327e631a3af0cd9b8abe2d3d6be6` | `deploy/compose.yaml` | Latest 26.x (published 2026-12-04). Java `jdk-25.0.5.1+2`, Ubuntu 24.04 base. |
| PostgreSQL | `postgres:17.12-alpine3.24` | `sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73` | `deploy/compose.yaml`, `deploy/scripts/lib.sh` (kernel probe) | PostgreSQL 15–18 supported from CB 26.8 [1]. |
| nginx (frontend runtime) | `nginx:1.30.8-alpine3.24` | `sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3` | `frontend/Dockerfile` | Official image run as UID 101 (ADR-026, proposed). `nginxinc/nginx-unprivileged` was at 1.30.6, affected by CVE-2026-123007, -123633, -121810, -123634, -113425, -125283, -118899, -120967 (fixed in 1.30.7) [2]. |
| Python (backend, scanner) | `python:3.13.18-slim-trixie` | `sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` | `backend/Dockerfile`, `scanner/Dockerfile` | Debian 13. |
| Node (frontend build stage only) | `node:24.23.0-alpine3.24` | `sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c` | `frontend/Dockerfile` | Not present at runtime. |

Locally built images: `dsp/frontend:0.1.0`, `dsp/backend:0.1.0`, `dsp/scanner:0.1.0`.

## Development and check tools (containers, nothing installed on the host)

| Tool | Image | Digest | Used by |
|---|---|---|---|
| uv 0.13.13 | `ghcr.io/astral-sh/uv:0.13.13-python3.13-trixie-slim` | `sha256:9e39bc6371dd6bbbff46f98f7228ad4aa0ba50a4082055908b4344f205c49e00` | Generating `requirements*.lock` (hashes) |
| Hadolint 2.15.1 | `hadolint/hadolint:v2.15.1` | `sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d` | `make check` |
| ShellCheck 0.12.0 | `koalaman/shellcheck:v0.12.0` | `sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149` | `make check` |

Lock regeneration (from the repository root, Git Bash or Linux):

```bash
docker run --rm -e UV_CACHE_DIR=/tmp/uvc -v "$PWD/backend:/src" -w /src \
  ghcr.io/astral-sh/uv:0.13.13-python3.13-trixie-slim@sha256:9e39bc6371dd6bbbff46f98f7228ad4aa0ba50a4082055908b4344f205c49e00 \
  sh -c 'uv pip compile pyproject.toml --generate-hashes --python-version 3.13 --no-header -o requirements.lock &&
         uv pip compile pyproject.toml --group dev --generate-hashes --python-version 3.13 --no-header -o requirements-dev.lock'
# same for scanner/
```

## Python dependencies (backend and scanner, identical runtime set)

Installed with `pip install --no-deps --require-hashes`. Full hashes in `backend/requirements.lock` and
`scanner/requirements.lock`.

| Package | Version | | Package | Version |
|---|---|---|---|---|
| fastapi | 0.165.2 | | starlette | 1.10.0 |
| uvicorn | 0.55.0 | | pydantic / pydantic-core | 2.14.4 / 2.50.5 |
| anyio | 4.16.0 | | h11 | 0.16.0 |
| click | 8.5.1 | | idna | 3.21 |
| typing-extensions | 4.16.0 | | typing-inspection | 0.4.5 |
| annotated-types | 0.8.0 | | annotated-doc | 0.0.7 |
| opentelemetry-api | 1.46.1 | | | |

`opentelemetry-api` is a transitive dependency of FastAPI 0.165. Without an SDK and exporter it is a no-op: nothing is
emitted, and the backend has no exporter configured (no telemetry, CLAUDE.md).

Development set (`requirements-dev.lock`): pytest 9.2.0, httpx 0.29.0, ruff 0.17.6, mypy 2.4.1, **coverage 7.18.0**
(added in Phase 02 to enforce the coverage floors of TESTING-STRATEGY §3; dev/test stage only, never in a runtime
image; pinned with hashes; approved by the owner in the Phase 02 final review, 2026-12-07) and their dependencies.

## Frontend dependencies (npm, `frontend/package-lock.json`, `npm ci --ignore-scripts`)

| Package | Version | Scope |
|---|---|---|
| react, react-dom | 19.3.1 | runtime bundle |
| vite | 8.4.1 | build |
| @vitejs/plugin-react | 6.3.1 | build |
| typescript | 7.0.2 | build (type check) |
| @types/react / @types/react-dom | 19.3.3 / 19.3.0 | build |

70 packages in the lock; `npm audit`: 0 vulnerabilities (2026-12-07).

## Not yet pinned (later phases)

Scanner tools: Semgrep CE, Trivy (0.69.4–0.69.6 forbidden, GHSA-69fq-xp46-6x23), Gitleaks, Checkov, SonarScanner CLI,
git: Phase 03 (with SHA-256 checksums and signatures where offered). WeasyPrint/Jinja2: Phase 05. UI libraries
(Tailwind, shadcn/ui, TanStack Query, react-i18next): Phase 06.

## References

1. SonarQube Community Build, *Installing the database*:
   https://docs.sonarsource.com/sonarqube-community-build/server-installation/installing-the-database
2. nginx security advisories: https://nginx.org/en/security_advisories.html and https://nginx.org/en/CHANGES-1.30
