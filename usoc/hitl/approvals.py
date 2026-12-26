"""HITL approvals as an event-sourced state machine.

Every transition is committed to the evidence ledger BEFORE in-memory state changes (fail-closed), so state
survives restarts (`from_ledger`). Grants are single-use: `consume` is atomic and bound to action + scope.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum


class ApprovalError(PermissionError):
    ...


class State(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    CONSUMED = "consumed"
    REVOKED = "revoked"
    EXPIRED = "expired"


RISKS = {"high": 1, "critical": 2}  # distinct approvers required
MAX_TTL = 86_400


@dataclass
class Grant:
    id: str
    action: str
    scope: str
    requester: str
    risk: str
    created: float
    ttl: float
    approvers: set[str] = field(default_factory=set)
    consumed_by: str | None = None
    revoked: bool = False

    @property
    def needed(self) -> int:
        return RISKS[self.risk]

    def state(self, now: float) -> State:
        if self.revoked:
            return State.REVOKED
        if self.consumed_by:
            return State.CONSUMED
        if now > self.created + self.ttl:
            return State.EXPIRED
        return State.APPROVED if len(self.approvers) >= self.needed else State.PENDING


class ApprovalService:
    def __init__(self, ledger=None, clock=time.time):
        self.ledger, self.clock, self.grants = ledger, clock, {}
        self._mu = threading.RLock()

    def _commit(self, kind: str, data: dict):
        if self.ledger:
            self.ledger.append(kind, data)  # durable first; raises -> no state change
        self._apply(kind, data)

    def _apply(self, kind: str, d: dict) -> None:
        if kind == "hitl.request":
            self.grants[d["grant"]] = Grant(
                d["grant"], d["action"], d["scope"], d["requester"], d["risk"], d["created"], d["ttl"]
            )
        elif kind == "hitl.approve":
            self.grants[d["grant"]].approvers.add(d["approver"])
        elif kind == "hitl.consume":
            self.grants[d["grant"]].consumed_by = d["consumer"]
        elif kind == "hitl.revoke":
            self.grants[d["grant"]].revoked = True

    @classmethod
    def from_ledger(cls, ledger, clock=time.time) -> "ApprovalService":
        svc = cls(None, clock)
        for r in ledger.records():
            if r["kind"].startswith("hitl."):
                svc._apply(r["kind"], r["data"])
        svc.ledger = ledger
        return svc

    def _live(self, gid: str) -> Grant:
        g = self.grants.get(gid)
        if g is None:
            raise ApprovalError("unknown_grant")
        return g

    def request(self, action: str, scope: str, requester: str, risk: str = "high", ttl: float = 900) -> Grant:
        if risk not in RISKS:
            raise ValueError(f"risk must be one of {sorted(RISKS)}")
        if not (0 < ttl <= MAX_TTL):
            raise ValueError("ttl out of range")
        with self._mu:
            gid = uuid.uuid4().hex
            self._commit(
                "hitl.request",
                {
                    "grant": gid,
                    "action": action,
                    "scope": scope,
                    "requester": requester,
                    "risk": risk,
                    "created": self.clock(),
                    "ttl": ttl,
                },
            )
            return self.grants[gid]

    def approve(self, gid: str, approver: str) -> Grant:
        with self._mu:
            g = self._live(gid)
            st = g.state(self.clock())
            if st in (State.EXPIRED, State.REVOKED, State.CONSUMED):
                raise ApprovalError(st.value)
            if approver == g.requester:
                raise ApprovalError("self_approval_forbidden")
            if approver in g.approvers:
                raise ApprovalError("duplicate_approver")
            self._commit("hitl.approve", {"grant": gid, "approver": approver})
            return g

    def revoke(self, gid: str, by: str) -> None:
        with self._mu:
            self._live(gid)
            self._commit("hitl.revoke", {"grant": gid, "by": by})

    def consume(self, gid: str, action: str, scope: str, consumer: str) -> Grant:
        """Atomically spend the grant. Raises ApprovalError with a precise reason; a spent grant can never be replayed."""
        with self._mu:
            g = self._live(gid)
            st = g.state(self.clock())
            if st is not State.APPROVED:
                raise ApprovalError(f"grant_{st.value}")
            if g.action != action or g.scope != scope:
                raise ApprovalError("grant_scope_mismatch")
            self._commit("hitl.consume", {"grant": gid, "consumer": consumer, "action": action, "scope": scope})
            return g
