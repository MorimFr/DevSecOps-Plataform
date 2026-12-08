# syntax=docker/dockerfile:1
# DevSecOps Platform scanner worker. Build context: repository root (scanner/Dockerfile.dockerignore).
# Phase 03: worker API, engine and the five pinned scanner tools; Phase 04: git and the source
# acquisition helpers (engine/sources). Pins and checksums: VERSIONS.md.
ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS base
# git for the Git sources (Phase 04, SECURITY section 5.2): the Debian package pinned to its exact
# version (VERSIONS.md; the build fails when the mirror no longer serves it). Platform-only
# configuration and the askpass helper; git-lfs is not installed.
ARG GIT_VERSION=1:2.47.3-0+deb13u1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends "git=${GIT_VERSION}" \
 && rm -rf /var/lib/apt/lists/* \
 && test -x /usr/bin/git \
 && ! command -v git-lfs
COPY scanner/tools/git/gitconfig /etc/dsp/gitconfig
COPY --chmod=0755 scanner/tools/git/askpass.sh /usr/local/libexec/dsp-git-askpass

FROM base AS deps
COPY scanner/requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-deps --require-hashes -r /tmp/requirements.lock \
 && /opt/venv/bin/pip uninstall -y pip

# Scanner tools (Phase 03, ADR-013/014). Downloads are verified against the SHA-256 pins below
# (VERSIONS.md) by a standard-library installer; Python tools get their own hash-locked venvs.
# Nothing here runs at analysis time; the runtime image has no network (ADR-021).
FROM base AS tools
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG SONAR_SCANNER_VERSION=8.5.0.16571
ARG SONAR_SCANNER_SHA256=62a200079f5ed38682e59ce5fb507f75b7a3c8dd672cfaf647be15a2406422cd
ARG SEMGREP_RULES_COMMIT=a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
ARG SEMGREP_RULES_SHA256=e5a7ec33035fc7707b87385cb99e1228c76b1604efe5439e92891f3005714cc3
# Semgrep rule directories vendored (programming languages, IaC and generic patterns). Excluded:
# `ai` (best practices, not security), `apex` and `elixir` (Pro engine only: Semgrep CE cannot
# parse them), helper and metadata folders.
ARG SEMGREP_RULE_DIRS="bash c clojure csharp dockerfile generic go html java javascript json kotlin ocaml package_managers php problem-based-packs python ruby rust scala solidity swift terraform typescript yaml"
COPY scanner/tools/install_tools.py /tmp/install_tools.py
COPY scanner/tools/semgrep/requirements.lock /tmp/semgrep.lock
COPY scanner/tools/checkov/requirements.lock /tmp/checkov.lock
# hadolint ignore=SC2086
RUN python -I /tmp/install_tools.py tar \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      "${GITLEAKS_SHA256}" /opt/tools/bin gitleaks \
 && python -I /tmp/install_tools.py tar \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      "${TRIVY_SHA256}" /opt/tools/bin trivy \
 && python -I /tmp/install_tools.py zip \
      "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VERSION}-linux-x64.zip" \
      "${SONAR_SCANNER_SHA256}" /opt/tools/sonar-scanner \
 && python -I /tmp/install_tools.py rules \
      "https://github.com/semgrep/semgrep-rules/archive/${SEMGREP_RULES_COMMIT}.tar.gz" \
      "${SEMGREP_RULES_SHA256}" /opt/tools/rules/semgrep ${SEMGREP_RULE_DIRS} \
 && python -m venv /opt/tools/semgrep \
 && /opt/tools/semgrep/bin/pip install --no-deps --require-hashes -r /tmp/semgrep.lock \
 && /opt/tools/semgrep/bin/pip uninstall -y pip \
 && python -m venv /opt/tools/checkov \
 && /opt/tools/checkov/bin/pip install --no-deps --require-hashes -r /tmp/checkov.lock \
 && /opt/tools/checkov/bin/pip uninstall -y pip \
 && find /opt/tools -name '__pycache__' -prune -exec rm -rf {} + \
 && python -I /tmp/install_tools.py manifest /opt/tools/versions.json \
      "gitleaks=${GITLEAKS_VERSION}" "trivy=${TRIVY_VERSION}" "sonar-scanner=${SONAR_SCANNER_VERSION}" \
      "semgrep-rules=${SEMGREP_RULES_COMMIT}" "semgrep=1.187.0" "checkov=3.4.11"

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
 && coverage report --include='engine/sandbox/*,engine/sources/*' --fail-under=90 \
 && coverage report --fail-under=80

FROM base AS runtime
RUN groupadd --system --gid 10001 dsp \
 && useradd --system --uid 10001 --gid dsp --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dsp \
 && install -d -o 10001 -g 10001 -m 0700 /workspaces \
 && install -d -o 10001 -g 10001 -m 0755 /cache \
 && test -x /usr/bin/prlimit
COPY --from=deps /opt/venv /opt/venv
COPY --from=tools /opt/tools /opt/tools
COPY scanner/tools/config /opt/tools/config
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
