"""Container health check and readiness wait: ``/livez`` over loopback (no credentials).

``python -m app.healthcheck``                 exit 0 when the backend answers.
``python -m app.healthcheck --wait-sonar N``  wait up to N seconds for the SonarQube gate to open
                                              (used by ``make up``; prints the gate state).
"""

from __future__ import annotations

import http.client
import json
import sys
import time


def livez() -> dict[str, object] | None:
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=3)
    try:
        conn.request("GET", "/livez")
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
    finally:
        conn.close()


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--wait-sonar":
        deadline = time.monotonic() + float(argv[1])
        last: object = None
        while time.monotonic() < deadline:
            data = livez()
            sonar = data.get("sonar") if data else None
            last = sonar
            if isinstance(sonar, dict) and sonar.get("open") is True and data and data.get("ready"):
                print(json.dumps({"sonar": sonar, "ready": True}))
                return 0
            time.sleep(3)
        print(json.dumps({"sonar": last, "ready": False}))
        return 1
    return 0 if livez() is not None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
