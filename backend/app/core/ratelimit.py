"""In-memory token buckets (IMPLEMENTATION-PLAN Phase 02, task 6).

The platform has one operator, and every browser request arrives from the frontend's address,
so buckets are keyed by route class, not by client. They bound accidental loops and scripted
abuse through the published port; they are not an authentication control.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(slots=True)
class TokenBucket:
    capacity: float
    refill_per_second: float
    clock: Callable[[], float] = time.monotonic
    tokens: float = field(init=False)
    updated: float = field(init=False)

    def __post_init__(self) -> None:
        self.tokens = self.capacity
        self.updated = self.clock()

    def take(self, amount: float = 1.0) -> bool:
        now = self.clock()
        self.tokens = min(
            self.capacity, self.tokens + (now - self.updated) * self.refill_per_second
        )
        self.updated = now
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.buckets: dict[str, TokenBucket] = {}

    def configure(self, key: str, per_minute: int, burst: int) -> None:
        self.buckets[key] = TokenBucket(burst, per_minute / 60.0, self.clock)

    def allow(self, key: str) -> bool:
        bucket = self.buckets.get(key)
        return True if bucket is None else bucket.take()
