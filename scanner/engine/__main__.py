"""Scanner worker entry point: ``python -m engine`` (PID 1 in the container).

Order matters: become non-dumpable and the child subreaper before anything else runs. The
worker holds no secret, only the verifier (ADR-027, see ``process_security``).
"""

from __future__ import annotations

import logging
import sys

import uvicorn

from dsp_common.netid import PeerIdentity
from engine.adapters.fake import default_fakes
from engine.adapters.registry import AdapterRegistry
from engine.config import load_config
from engine.jobs import JobManager
from engine.process_security import (
    VerifierError,
    load_verifier,
    set_child_subreaper,
    set_non_dumpable,
)
from engine.sandbox.confine import MIN_ABI
from engine.sandbox.runner import SandboxRunner
from engine.uploads import UploadStore
from engine.worker_api.app import create_app
from engine.workspace import WorkspaceManager


def main() -> int:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format='{"level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
    )
    log = logging.getLogger("dsp.scanner")
    set_non_dumpable()
    set_child_subreaper()
    config = load_config()
    try:
        verifier = load_verifier(config.verifier_path)
    except (OSError, VerifierError) as exc:
        log.error("cannot load the worker verifier: %s", type(exc).__name__)
        return 2
    registry = AdapterRegistry()
    if config.test_mode:
        # Phase 02: only the FakeAdapter exists. Real adapters arrive in Phase 03.
        for adapter in default_fakes(proxy_host=config.backend_service):
            registry.register(adapter)
        log.warning("TEST MODE: synthetic sources, scenarios and fake adapters are enabled")
    runner = SandboxRunner()
    if runner.sandbox_abi < MIN_ABI:
        # Fail closed: every tool run will exit 125 without running (confine.py).
        log.error("Landlock ABI %d < %d: tools cannot run", runner.sandbox_abi, MIN_ABI)
    else:
        log.info("tool confinement: Landlock ABI %d", runner.sandbox_abi)
    workspaces = WorkspaceManager(config.workspaces, config.workspace_quota_bytes)
    uploads = UploadStore(
        workspaces, config.upload_max_bytes, config.upload_ttl_seconds, config.max_pending_uploads
    )
    manager = JobManager(config, registry, runner, workspaces, uploads)
    app = create_app(
        manager,
        uploads,
        PeerIdentity([config.backend_service]),
        verifier,
        registry.describe(),
        config.max_request_bytes,
    )
    log.info("scanner worker started (instance %s)", manager.instance_id)
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 - attached only to the internal `core` network
        port=8080,
        workers=1,
        server_header=False,
        proxy_headers=False,
        access_log=False,
        log_config=None,
        timeout_graceful_shutdown=10,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
