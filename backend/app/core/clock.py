"""Injectable clock so that retention and windows are tested with a fake clock (FT-RET-01)."""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now(self) -> float:
        """Wall-clock seconds (displayed timestamps, retention deadlines)."""
        ...

    def monotonic(self) -> float:
        """Monotonic seconds (timeouts)."""
        ...


class SystemClock:
    def now(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()
