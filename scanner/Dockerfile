# syntax=docker/dockerfile:1
# DevSecOps Platform scanner worker. Build context: repository root (scanner/Dockerfile.dockerignore).
# Phase 02: worker API, engine and the FakeAdapter. Real tools arrive in Phase 03. Pins: VERSIONS.md.
ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

FROM base AS deps
COPY scanner/requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements.lock \
 && /opt/venv/bin/pip uninstall -y pip

# Development tools (lint, types, tests, coverage). Used by `make check`.
FROM base AS dev
COPY scanner/requirements-dev.lock /tmp/requirements-dev.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements-dev.lock
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src

# Static checks, unit tests and coverage floors (TESTING-STRATEGY section 3):
#   docker build -f scanner/Dockerfile --target test .
FROM dev AS test
COPY scanner/pyproject.toml ./
COPY shared/dsp_common ./dsp_common
COPY shared/schemas ./schemas
COPY scanner/engine ./engine
COPY scanner/tests ./tests
RUN ruff check engine dsp_common tests \
 && ruff format --check engine dsp_common tests \
 && mypy \
 && coverage run -m pytest \
 && coverage combine -q \
 && coverage report --include='engine/sandbox/*' --fail-under=90 \
 && coverage report --fail-under=80

FROM base AS runtime
RUN groupadd --system --gid 10001 dsp \
 && useradd --system --uid 10001 --gid dsp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dsp \
 && install -d -o 10001 -g 10001 -m 0700 /workspaces \
 && test -x /usr/bin/prlimit
COPY --from=deps /opt/venv /opt/venv
COPY shared/dsp_common /opt/dsp/dsp_common
COPY scanner/engine /opt/dsp/engine
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/dsp
WORKDIR /opt/dsp
USER 10001:10001
EXPOSE 8080
# The worker must be PID 1 (no init wrapper): it is the subreaper of every tool process and
# reaps them itself (SECURITY section 5.4). It holds no secret (ADR-027).
CMD ["python", "-m", "engine"]
