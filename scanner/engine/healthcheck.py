"""Container health check: unauthenticated ``/livez`` over loopback (no secret needed)."""

from __future__ import annotations

import http.client
import sys


def main() -> int:
    conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3)
    try:
        conn.request("GET", "/livez")
        return 0 if conn.getresponse().status == 204 else 1
    except OSError:
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
