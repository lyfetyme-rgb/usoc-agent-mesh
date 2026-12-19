"""All 13 USOC subsystems with a live-connector slot each. Without a configured connector a subsystem
reports `degraded` instead of pretending to be live."""
from __future__ import annotations

import asyncio
import os

import httpx

from usoc.core.resilience import CircuitBreaker, retry

CATALOG = {
    "acie": "Real telemetry, calibration, eBPF/XDP",
    "aicee": "Live orchestration and infrastructure connections",
    "seraphim": "Live policy enforcement integration",
    "bengal": "Production assurance integration",
    "cohesion": "Live mission-contract enforcement",
    "cyberstrike": "Authorized external sandbox integration",
    "oekp": "Production evidence sealing and retention",
    "csssf": "Live security data connections",
    "geos": "Live geospatial data connections",
    "shell": "Distributed event broker and production keys",
    "dashboard": "Complete live frontend integration",
    "hitl": "Enterprise approval service integration",
    "findskills": "Live enterprise marketplace",
}


class Retryable(Exception):
    ...


class HttpConnector:
    """Env: USOC_<KEY>_URL / USOC_<KEY>_TOKEN. Retries 5xx/transport errors with jitter, trips a breaker on sustained
    failure, and sends an Idempotency-Key so a retried delivery is safe for the receiver to de-duplicate."""

    def __init__(self, key, transport=None, breaker=None, sleep=asyncio.sleep):
        self.url = os.environ.get(f"USOC_{key.upper()}_URL")
        self.token = os.environ.get(f"USOC_{key.upper()}_TOKEN", "")
        self.http = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(5.0, connect=2.0))
        self.breaker = breaker or CircuitBreaker(trip_on=(Retryable, httpx.TransportError))
        self.sleep = sleep

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def _h(self, extra=None):
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        if extra:
            headers.update(extra)
        return headers

    async def health(self) -> bool:
        if not self.url:
            return False
        try:
            resp = await self.http.get(f"{self.url}/health", headers=self._h())
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def post(self, path, body, idempotency_key: str):
        async def once():
            r = await self.http.post(
                f"{self.url}{path}", json=body, headers=self._h({"Idempotency-Key": idempotency_key})
            )
            if r.status_code >= 500:
                raise Retryable(r.status_code)
            r.raise_for_status()
            return r.json()

        return await self.breaker.call(lambda: retry(once, retry_on=(Retryable, httpx.TransportError), sleep=self.sleep))

    async def aclose(self) -> None:
        await self.http.aclose()


class Subsystem:
    def __init__(self, key, remaining, approvals=None, high_risk=False, transport=None):
        self.key, self.remaining, self.approvals, self.high_risk = key, remaining, approvals, high_risk
        self.connector = HttpConnector(key, transport)

    async def status(self) -> dict:
        if not self.connector.configured:
            return {"name": self.key, "status": "not_configured", "needs": self.remaining}
        return {"name": self.key, "status": "live" if await self.connector.health() else "unreachable", "needs": None}

    def authorize(self, ev) -> None:
        """Cyber Strike: only inside an allow-listed sandbox AND with an approved, scope-bound HITL grant."""
        scopes = [s for s in os.environ.get("USOC_CYBERSTRIKE_SANDBOX_SCOPES", "").split(",") if s]
        tgt, gid = ev.payload.get("target"), ev.payload.get("grant_id")
        if tgt not in scopes:
            raise PermissionError("target outside authorized sandbox scope")
        if not (self.approvals and gid):
            raise PermissionError("no approved HITL grant")
        # single-use; raises ApprovalError (a PermissionError)
        self.approvals.consume(gid, ev.topic, tgt, consumer=ev.source)

    async def handle(self, ev) -> dict:
        if self.high_risk:
            self.authorize(ev)
        if not self.connector.configured:
            return {"status": "degraded", "reason": "live connector not configured", "needs": self.remaining}
        return await self.connector.post("/ingest", ev.body(), idempotency_key=ev.id)

    async def aclose(self) -> None:
        await self.connector.aclose()


def build_all(approvals=None, transport=None) -> dict[str, Subsystem]:
    return {
        k: Subsystem(k, v, approvals, high_risk=(k == "cyberstrike"), transport=transport)
        for k, v in CATALOG.items()
    }
