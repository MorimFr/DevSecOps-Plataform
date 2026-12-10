# syntax=docker/dockerfile:1
# DevSecOps Platform backend. Build context: repository root (backend/Dockerfile.dockerignore).
# Pins: VERSIONS.md.
ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS base
# WeasyPrint's system libraries and one local font family (Phase 05, PDF export). Exact Debian
# trixie versions (VERSIONS.md); no font or resource is ever fetched at run time.
ARG PANGO_VERSION=1.56.3-1
ARG HARFBUZZ_VERSION=10.2.0-1+deb13u1
ARG DEJAVU_VERSION=2.37-8
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      "libpango-1.0-0=${PANGO_VERSION}" \
      "libpangoft2-1.0-0=${PANGO_VERSION}" \
      "libharfbuzz-subset0=${HARFBUZZ_VERSION}" \
      "fonts-dejavu-core=${DEJAVU_VERSION}" \
 && rm -rf /var/lib/apt/lists/*

FROM base AS deps
COPY backend/requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements.lock \
 && /opt/venv/bin/pip uninstall -y pip

# Development tools (lint, types, tests, coverage). Used by `make check`.
FROM base AS dev
COPY backend/requirements-dev.lock /tmp/requirements-dev.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements-dev.lock
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src

# Static checks, unit tests and coverage floors (TESTING-STRATEGY section 3):
#   docker build -f backend/Dockerfile --target test .
FROM dev AS test
COPY backend/pyproject.toml ./
COPY shared/dsp_common ./dsp_common
COPY shared/schemas/report-v1.schema.json ./schemas/report-v1.schema.json
COPY backend/app ./app
COPY backend/tests ./tests
RUN ruff check app dsp_common tests \
 && ruff format --check app dsp_common tests \
 && mypy \
 && coverage run -m pytest \
 && coverage report --include='app/egress/*,app/analyses/*,app/findings/*,app/sessions/*,app/providers/*,app/reporting/*' --fail-under=90 \
 && coverage report --fail-under=80

FROM base AS runtime
RUN groupadd --system --gid 10001 dsp \
 && useradd --system --uid 10001 --gid dsp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dsp
COPY --from=deps /opt/venv /opt/venv
COPY shared/dsp_common /opt/dsp/dsp_common
COPY backend/app /opt/dsp/app
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/dsp
WORKDIR /opt/dsp
USER 10001:10001
# 8000: API (frontend only). 3128: egress gateway (scanner only, ADR-021).
EXPOSE 8000 3128
# One Uvicorn worker (ADR-002). No server header. Proxy headers are not trusted.
CMD ["uvicorn", "--factory", "app.main:build", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header", "--no-proxy-headers", "--no-access-log", "--timeout-graceful-shutdown", "10"]
