"""SHELL backbone: layered admission control, pluggable replay store, brokers.

Admission order is deliberate: cheap structural checks -> key resolution -> signature -> ACL -> replay.
Replay state is only written AFTER authentication, so unauthenticated traffic cannot exhaust the replay store.
"""
from __future__ import annotations

import asyncio
import heapq
import logging
import os
import threading
import time
from enum import Enum
from typing import Protocol

from usoc.core.events import SCHEMA_VERSION, Event
from usoc.core.keys import KeyResolutionError, KeyRing
from usoc.core.metrics import METRICS, Metrics

log = logging.getLogger("usoc.shell")


class Reject(str, Enum):
    SCHEMA = "schema_version"
    TTL = "bad_ttl"
    FUTURE = "timestamp_in_future"
    EXPIRED = "expired"
    KEY = "key_rejected"
    SIG = "bad_signature"
    ACL = "topic_not_permitted"
    REPLAY = "replay"
    SATURATED = "replay_store_saturated"


class AdmissionError(Exception):
    def __init__(self, reason: Reject, detail: str = ""):
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason


class ReplayStore(Protocol):
    def add_if_new(self, key: str, expires_at: float) -> bool: ...


class ReplayStoreSaturated(Exception):
    ...


class InMemoryReplayStore:
    """Entries live exactly until their validity window closes. At capacity we FAIL CLOSED (reject) rather than
    evict, because evicting a live id would re-open a replay window. Use a shared store (Redis SET NX PX) when
    running more than one admission node."""

    def __init__(self, capacity: int = 1_000_000, clock=time.time):
        self.capacity, self.clock = capacity, clock
        self._exp: dict[str, float] = {}
        self._heap: list[tuple[float, str]] = []
        self._l = threading.Lock()

    def add_if_new(self, key: str, expires_at: float) -> bool:
        with self._l:
            now = self.clock()
            while self._heap and self._heap[0][0] <= now:
                e, k = heapq.heappop(self._heap)
                if self._exp.get(k) == e:
                    del self._exp[k]
            if key in self._exp:
                return False
            if len(self._exp) >= self.capacity:
                raise ReplayStoreSaturated()
            self._exp[key] = expires_at
            heapq.heappush(self._heap, (expires_at, key))
            return True


class Admission:
    def __init__(
        self,
        keyring: KeyRing,
        acl: dict[str, tuple[str, ...]],
        replay: ReplayStore | None = None,
        max_skew: float = 30.0,
        max_ttl: float = 300.0,
        clock=time.time,
        metrics: Metrics = METRICS,
    ):
        self.keyring, self.acl, self.max_skew, self.max_ttl = keyring, acl, max_skew, max_ttl
        self.clock, self.metrics = clock, metrics
        self.replay = replay or InMemoryReplayStore(clock=clock)

    @staticmethod
    def _permitted(topic: str, prefixes) -> bool:  # segment-bounded: "acie" matches "acie.x", not "acie_evil.x"
        return any(topic == p or topic.startswith(p + ".") for p in prefixes)

    def admit(self, ev: Event) -> None:
        try:
            self._admit(ev)
        except AdmissionError as e:
            self.metrics.inc("usoc_admission_rejected_total", reason=e.reason.value, source=ev.source[:32])
            raise
        self.metrics.inc("usoc_admission_admitted_total", source=ev.source)

    def _admit(self, ev: Event) -> None:
        now = self.clock()
        if ev.v != SCHEMA_VERSION:
            raise AdmissionError(Reject.SCHEMA, str(ev.v))
        if not (0 < ev.ttl <= self.max_ttl):
            raise AdmissionError(Reject.TTL)
        if ev.ts - now > self.max_skew:
            raise AdmissionError(Reject.FUTURE)
        if now > ev.ts + ev.ttl:
            raise AdmissionError(Reject.EXPIRED)
        try:
            pub = self.keyring.resolve(ev.kid, ev.source, now)
        except KeyResolutionError as e:
            raise AdmissionError(Reject.KEY, e.reason)
        if not ev.verify(pub):
            raise AdmissionError(Reject.SIG)
        if not self._permitted(ev.topic, self.acl.get(ev.source, ())):
            raise AdmissionError(Reject.ACL, ev.topic)
        try:
            if not self.replay.add_if_new(f"{ev.source}:{ev.id}", ev.ts + ev.ttl + self.max_skew):
                raise AdmissionError(Reject.REPLAY)
        except ReplayStoreSaturated:
            raise AdmissionError(Reject.SATURATED)


class InMemoryBroker:
    def __init__(self, admission: Admission, metrics: Metrics = METRICS):
        self.admission, self.metrics, self.subs = admission, metrics, []

    async def publish(self, ev: Event) -> None:
        self.admission.admit(ev)
        for prefix, q in self.subs:
            if ev.topic.startswith(prefix):
                try:
                    q.put_nowait(ev)
                except asyncio.QueueFull:
                    self.metrics.inc("usoc_broker_dropped_total", reason="slow_consumer")

    def subscribe(self, prefix: str = "", maxsize: int = 10_000) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self.subs.append((prefix, q))
        return q


class NatsBroker:
    """Needs `pip install usoc-next[nats]`. Consumers re-run admission, so a compromised broker cannot inject events."""

    def __init__(self, admission: Admission, url: str | None = None, metrics: Metrics = METRICS):
        self.admission, self.metrics, self.nc = admission, metrics, None
        self.url = url or os.environ.get("USOC_NATS_URL", "nats://127.0.0.1:4222")

    async def connect(self):
        import nats

        self.nc = await nats.connect(self.url, max_reconnect_attempts=-1, reconnect_time_wait=1)

    async def publish(self, ev: Event) -> None:
        if self.nc is None:
            raise RuntimeError("NatsBroker.connect() must be called before publish()")
        await self.nc.publish(ev.topic, ev.to_json().encode())

    async def subscribe(self, subject: str, handler):
        if self.nc is None:
            raise RuntimeError("NatsBroker.connect() must be called before subscribe()")

        async def _cb(msg):
            try:
                ev = Event.from_json(msg.data.decode())
                self.admission.admit(ev)
            except AdmissionError:
                return  # already counted by Admission
            except Exception:  # malformed input: count + log, never crash the consumer
                self.metrics.inc("usoc_broker_malformed_total")
                log.exception("malformed message on %s", msg.subject)
                return
            try:
                await handler(ev)
            except Exception:
                self.metrics.inc("usoc_handler_errors_total")
                log.exception("handler failed for %s", ev.topic)

        return await self.nc.subscribe(subject, cb=_cb)
