"""Container health check: GET /api/health over loopback with an allowlisted Host header."""

from __future__ import annotations

import http.client
import os
import sys


def main() -> int:
    port = os.environ.get("DSP_PUBLIC_PORT", "3000")
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=3)
    try:
        conn.request("GET", "/api/health", headers={"Host": f"127.0.0.1:{port}"})
        return 0 if conn.getresponse().status == 200 else 1
    except OSError:
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
