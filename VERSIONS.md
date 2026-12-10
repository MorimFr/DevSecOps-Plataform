# Versions and pins

> Phase 01 — Docker Foundation (2026-12-07); scanner tools added in Phase 03 (2026-12-08). ADR-014: every image is referenced as `name:tag@sha256:digest`
> (multi-arch index digest), Python dependencies are hash-locked, npm dependencies are locked with integrity hashes.
> Never use `latest`. Updates are a manual, reviewed procedure: change the pin here and in the referencing file, then
> run `make check` and the Phase 01 validation.

## Runtime images

| Component | Image | Digest (index) | Referenced in | Notes |
|---|---|---|---|---|
| SonarQube Community Build | `sonarqube:26.12.0.136340-community` | `sha256:94ee8e7807f7eabc591eb00000a71d6d4e13327e631a3af0cd9b8abe2d3d6be6` | `deploy/compose.yaml` | Latest 26.x (published 2026-12-04). Java `jdk-25.0.5.1+2`, Ubuntu 24.04 base. |
| PostgreSQL | `postgres:17.12-alpine3.24` | `sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73` | `deploy/compose.yaml`, `deploy/scripts/lib.sh` (kernel probe) | PostgreSQL 15–18 supported from CB 26.8 [1]. |
| nginx (frontend runtime) | `nginx:1.30.8-alpine3.24` | `sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3` | `frontend/Dockerfile` | Official image run as UID 101 (ADR-026). `nginxinc/nginx-unprivileged` was at 1.30.6, affected by CVE-2026-123007, -123633, -121810, -123634, -113425, -125283, -118899, -120967 (fixed in 1.30.7) [2]. |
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

## Python dependencies (backend and scanner)

Installed with `pip install --no-deps --require-hashes`. Full hashes in `backend/requirements.lock` and
`scanner/requirements.lock`. The set below is common to both; the backend adds the provider packages listed after it
(Phase 04).

| Package | Version | | Package | Version |
|---|---|---|---|---|
| fastapi | 0.165.2 | | starlette | 1.10.0 |
| uvicorn | 0.55.0 | | pydantic / pydantic-core | 2.14.4 / 2.50.5 |
| anyio | 4.16.0 | | h11 | 0.16.0 |
| click | 8.5.1 | | idna | 3.21 |
| typing-extensions | 4.16.0 | | typing-inspection | 0.4.5 |
| annotated-types | 0.8.0 | | annotated-doc | 0.0.7 |
| opentelemetry-api | 1.46.1 | | | |

Backend only (Phase 04, ADR-010/ADR-020/ADR-033 item 9): **msal 1.39.0** (Microsoft Entra ID sign-in for Azure
DevOps) and what it requires. Licences as declared in the installed packages' metadata:

| Package | Version | Licence | Why |
|---|---|---|---|
| msal | 1.39.0 | MIT | Entra authorization code + PKCE, token refresh |
| pyjwt | 2.15.1 | MIT | MSAL: ID token handling |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | PyJWT / MSAL |
| cffi | 2.1.1 | MIT-0 | cryptography |
| pycparser | 3.12 | BSD-3-Clause | cffi |
| requests | 2.34.2 | Apache-2.0 | imported by MSAL; never used for a request (the platform passes its allowlisted client as `http_client`) |
| urllib3 | 2.8.0 | MIT | requests |
| charset-normalizer | 3.5.3 | MIT | requests |
| certifi | 2026.11.20 | MPL-2.0 (unmodified, file-level copyleft) | requests; the platform's client uses the system CA store |

`idna` 3.21 is already in the common set. The GitHub client uses the standard library only.

Backend only (Phase 05, ADR-020/ADR-035): **Jinja2 3.1.6** (HTML report) and **WeasyPrint 70.0** (PDF report), with
what they require. Hashes in `backend/requirements.lock`; licences as declared in the installed packages' metadata:

| Package | Version | Licence | Why |
|---|---|---|---|
| jinja2 | 3.1.6 | BSD-3-Clause | HTML report template (autoescape, `StrictUndefined`) |
| markupsafe | 3.0.4 | BSD-3-Clause | Jinja2 escaping |
| weasyprint | 70.0 | BSD-3-Clause | PDF rendering in a child process, deny-all URL fetcher |
| pydyf | 0.13.0 | BSD-3-Clause | WeasyPrint: PDF writer |
| tinyhtml5 | 2.1.0 | MIT | WeasyPrint: HTML parser |
| tinycss2 | 1.5.1 | BSD-3-Clause | WeasyPrint: CSS parser |
| cssselect2 | 0.10.1 | BSD-3-Clause | WeasyPrint: CSS selectors |
| webencodings | 0.6.1 | BSD-3-Clause | tinycss2 / tinyhtml5 |
| pyphen | 0.19.0 | GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1 | WeasyPrint: hyphenation dictionaries. Tri-licensed; the platform uses it unmodified under the MPL-1.1 or LGPL-2.1 option (no copyleft obligation on the platform's own code). |
| pillow | 13.0.0 | MIT-CMU | WeasyPrint: images (the report has none) |
| fonttools | 4.69.1 | MIT | WeasyPrint: font subsetting |
| brotli | 1.2.1 | MIT | fonttools (WOFF2) |
| zopfli | 0.4.3 | Apache-2.0 | fonttools |

`cffi` 2.1.1 (WeasyPrint's binding to Pango) is already in the Phase 04 set.

Pyphen's bundled hyphenation dictionaries may carry narrower licences than its code; this reading is not a legal
review. A known gap until the Phase 09 licence review (owner, 2026-12-09).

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

## Scanner tools (Phase 03, `scanner/Dockerfile`, `tools` stage)

Downloaded once at image build by `scanner/tools/install_tools.py` (standard library), which verifies the SHA-256
before extracting. The versions are recorded in `/opt/tools/versions.json` and reported with every result. Nothing is
updated at run time.

| Tool | Version | Source | Verification |
|---|---|---|---|
| Gitleaks | 8.30.1 | GitHub release `gitleaks_8.30.1_linux_x64.tar.gz` | SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| Trivy | 0.76.2 | GitHub release `trivy_0.76.2_Linux-64bit.tar.gz` | SHA-256 `bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf`. 0.69.4–0.69.6 forbidden (GHSA-69fq-xp46-6x23). |
| SonarScanner CLI | 8.5.0.16571 (bundled JRE, linux-x64) | `binaries.sonarsource.com` | SHA-256 `62a200079f5ed38682e59ce5fb507f75b7a3c8dd672cfaf647be15a2406422cd` |
| Semgrep CE | 1.187.0 | PyPI, own venv `/opt/tools/semgrep` | `scanner/tools/semgrep/requirements.lock` (67 packages, `--require-hashes`, `--no-deps`) |
| Semgrep rules | commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` | `semgrep/semgrep-rules` archive, language directories only | SHA-256 `e5a7ec33035fc7707b87385cb99e1228c76b1604efe5439e92891f3005714cc3`. Semgrep Rules License v1.0 (internal use only). |
| Checkov | 3.4.11 | PyPI, own venv `/opt/tools/checkov` | `scanner/tools/checkov/requirements.lock` (96 packages, `--require-hashes`, `--no-deps`) |

The Trivy vulnerability DB (`trivy-db:2`) is **data, not a tool**: it is fetched by the maintenance action through the
egress gateway (ADR-013/021/031), verified against the layer digest and size in its OCI manifest, and its digest and date are shown
with every Trivy result. The Java index DB is not fetched (ADR-031).

Analyzers bundled in `sonarqube:26.12.0.136340-community` (not separately pinned; they come with the image digest):
csharp 10.37.0.15768, flex 2.18.0.6281, go 1.49.0.9582, html 3.33.0.9779, iac 2.28.0.24820, jacoco 1.7.0.5925,
java 9.0.0.60184, javascript 14.6.0.46571 (multi-platform, 128.5 MB), kotlin 3.14.0.11245, php 4.3.0.27406,
python 5.33.0.48743, text 2.56.0.14025, vbnet 10.37.0.15768, xml 2.20.0.18555.

## Scanner system packages (Phase 04, `scanner/Dockerfile`)

| Package | Version | Source | Notes |
|---|---|---|---|
| git | `1:2.47.3-0+deb13u1` (git 2.47.3) | Debian 13 (trixie) archive, `apt-get install git=<version>` | Pinned by `ARG GIT_VERSION`. Runs only as a confined process with the platform configuration (SECURITY §5.2). git-lfs is not installed. Update with Debian security releases; the build fails, rather than drifting, once the archive stops serving this version. |

## Backend system packages (Phase 05, `backend/Dockerfile`, `base` stage)

From the Debian 13 (trixie) archive, `apt-get install <package>=<version>`, pinned by `ARG`s. The build fails, rather
than drifting, once the archive stops serving a version. Their own dependencies are not pinned (as for the scanner's
git): apt resolves them from the archive at build time. Licences as the Debian copyright file in the image states them
for the package's main files (`/usr/share/doc/<package>/copyright`, read 2026-12-09): the `Files: *` stanza of the
machine-readable (DEP-5) files; libfontconfig1's file is free-form text with no `Files:` stanza, and its licence is
read from the permission notice in it. Single files can carry other licences listed there. The platform uses them
unmodified, as shared libraries, a font and programs it runs. This is the project's reading, not a legal review. The
owner confirmed on 2026-12-09 that the unpinned transitive packages stay a known gap until the Phase 09 licence
review.

| Package | Version | Licence | Notes |
|---|---|---|---|
| libpango-1.0-0, libpangoft2-1.0-0 | 1.56.3-1 | LGPL-2+ and LGPL-2.1+ | WeasyPrint text layout (`ARG PANGO_VERSION`) |
| libharfbuzz-subset0 | 10.2.0-1+deb13u1 | MIT | WeasyPrint font subsetting (`ARG HARFBUZZ_VERSION`) |
| fonts-dejavu-core | 2.37-8 | bitstream-vera | The only font in the image (`ARG DEJAVU_VERSION`). No font is ever fetched. |
| libfontconfig1, libfreetype6, libharfbuzz0b | 2.15.0-2.3, 2.13.3+dfsg-1+deb13u2, 10.2.0-1+deb13u1 | MIT-style (Keith Packard's permission notice); FTL; MIT | Installed as dependencies of the above (versions observed in the image) |
| util-linux | 2.41.5-0+deb13u1 | GPL-2+ | Not installed by the Dockerfile: an Essential package of the Debian base, fixed by the base image digest (version observed in the image). Its `/usr/bin/choom` and `/usr/bin/prlimit` start the PDF child with its OOM score and rlimits applied from `exec` (SECURITY §5.6); the scanner uses the same `prlimit` for its tools. |

## Project CI (ADR-034, `.github/workflows/`)

| Item | Version | Pin | Notes |
|---|---|---|---|
| Runner image | `ubuntu-24.04` (image 20261129.29.1, kernel 7.0.0-1020-azure, Docker 28.0.4, Compose 2.38.2 at the time of writing) | label | GitHub-maintained and updated weekly; every heavy job records the facts it depends on in its runner probe. Not `ubuntu-latest`. |
| `actions/checkout` | v7.0.1 | commit `3d3c42e5aac5ba805825da76410c181273ba90b1` | `persist-credentials: false` |
| `actions/upload-artifact` | v7.0.2 | commit `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | heavy-test diagnostics, 7-day retention |
| Gitleaks (secret scan of the repository) | 8.30.1 | SHA-256 of the release tarball, as in the scanner tools table above | `.gitleaks.toml` extends the defaults |

## Not yet pinned (later phases)

UI libraries (Tailwind, shadcn/ui, TanStack Query, react-i18next): Phase 06.

## References

1. SonarQube Community Build, *Installing the database*:
   https://docs.sonarsource.com/sonarqube-community-build/server-installation/installing-the-database
2. nginx security advisories: https://nginx.org/en/security_advisories.html and https://nginx.org/en/CHANGES-1.30
