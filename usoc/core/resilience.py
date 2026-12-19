"""Retry with full-jitter backoff and a circuit breaker (injectable clock/sleep/rng => deterministic tests)."""
from __future__ import annotations

import asyncio
import random
import time


class CircuitOpen(Exception):
    ...


class CircuitBreaker:
    def __init__(
        self,
        failure_threshold: int = 5,
        reset_after: float = 30.0,
        trip_on=(Exception,),
        clock=time.monotonic,
    ):
        self.threshold = failure_threshold
        self.reset_after = reset_after
        self.trip_on = trip_on
        self.clock = clock
        self.failures = 0
        self.opened_at = None
        self.probing = False

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half_open" if self.clock() - self.opened_at >= self.reset_after else "open"

    async def call(self, fn):
        st = self.state
        if st == "open" or (st == "half_open" and self.probing):
            raise CircuitOpen()
        if st == "half_open":
            self.probing = True
        try:
            result = await fn()
        except self.trip_on:
            self.failures += 1
            if st == "half_open" or self.failures >= self.threshold:
                self.opened_at = self.clock()
            raise
        else:
            self.failures, self.opened_at = 0, None
            return result
        finally:
            self.probing = False


async def retry(fn, attempts=3, base=0.1, cap=2.0, retry_on=(Exception,), sleep=asyncio.sleep, rng=random.random):
    for i in range(attempts):
        try:
            return await fn()
        except retry_on:
            if i == attempts - 1:
                raise
            await sleep(rng() * min(cap, base * 2**i))  # "full jitter"
