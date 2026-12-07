# syntax=docker/dockerfile:1
# DevSecOps Platform scanner (Phase 01 skeleton: worker API only; tools arrive in Phase 03).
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

FROM base AS dev
COPY requirements-dev.lock /tmp/requirements-dev.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements-dev.lock
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src

FROM dev AS test
COPY pyproject.toml ./
COPY engine ./engine
COPY tests ./tests
RUN ruff check engine tests \
 && ruff format --check engine tests \
 && mypy \
 && pytest

FROM base AS runtime
RUN groupadd --system --gid 10001 dsp \
 && useradd --system --uid 10001 --gid dsp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dsp \
 && install -d -o 10001 -g 10001 -m 0700 /workspaces
COPY --from=deps /opt/venv /opt/venv
COPY engine /opt/dsp/engine
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/dsp
WORKDIR /opt/dsp
USER 10001:10001
EXPOSE 8080
# The worker must be PID 1 (no init wrapper): an init process would keep a dumpable copy of the
# environment, including the worker secret (H-23).
CMD ["python", "-m", "engine"]
