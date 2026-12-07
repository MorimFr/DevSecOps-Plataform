# syntax=docker/dockerfile:1
# DevSecOps Platform backend (Phase 01 skeleton). Pins: VERSIONS.md.
ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

FROM base AS deps
COPY requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements.lock \
 && /opt/venv/bin/pip uninstall -y pip

# Development tools (lint, types, tests). Used by `make check`.
FROM base AS dev
COPY requirements-dev.lock /tmp/requirements-dev.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements-dev.lock
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src

# Static checks and unit tests: docker build --target test backend/
FROM dev AS test
COPY pyproject.toml ./
COPY app ./app
COPY tests ./tests
RUN ruff check app tests \
 && ruff format --check app tests \
 && mypy \
 && pytest

FROM base AS runtime
RUN groupadd --system --gid 10001 dsp \
 && useradd --system --uid 10001 --gid dsp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dsp
COPY --from=deps /opt/venv /opt/venv
COPY app /opt/dsp/app
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/dsp
WORKDIR /opt/dsp
USER 10001:10001
EXPOSE 8000
# One Uvicorn worker (ADR-002). No server header. Proxy headers are not trusted.
CMD ["uvicorn", "--factory", "app.main:build", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header", "--no-proxy-headers"]
