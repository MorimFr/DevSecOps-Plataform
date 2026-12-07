"""Scanner worker entry point: ``python -m engine``.

Order matters: become non-dumpable and take the secret out of the environment before anything
else runs (H-23 fallback, see ``process_security``).
"""

from __future__ import annotations

import logging
import sys

import uvicorn

from engine.process_security import SecretError, set_non_dumpable, take_secret
from engine.worker_api.app import create_app


def main() -> int:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format='{"level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
    )
    log = logging.getLogger("dsp.scanner")
    set_non_dumpable()
    try:
        secret = take_secret()
    except SecretError as exc:
        log.error("%s", exc)
        return 2
    app = create_app(secret)
    del secret
    log.info("scanner worker started")
    uvicorn.run(
        app,
        host="0.0.0.0",  # noqa: S104 - attached only to the internal `core` network
        port=8080,
        workers=1,
        server_header=False,
        proxy_headers=False,
        access_log=False,
        log_config=None,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
