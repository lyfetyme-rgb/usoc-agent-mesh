"""Dashboard backend: fan-in (SSE of every SHELL event) + fan-out (approvals, skill search/invoke, status)."""
from __future__ import annotations

import asyncio
import json

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse, StreamingResponse

from usoc.core.metrics import METRICS
from usoc.hitl.approvals import ApprovalError
from usoc.iam.auth import require_role


def create_app(broker, subsystems, approvals, skills, verifier) -> FastAPI:
    app = FastAPI(title="USOC Dashboard API")
    viewer, operator, approver = (require_role(verifier, r) for r in ("viewer", "operator", "approver"))

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/subsystems")
    async def status(_=Depends(viewer)):
        return [await s.status() for s in subsystems.values()]

    @app.get("/events")
    async def events(prefix: str = "", _=Depends(viewer)):
        q = broker.subscribe(prefix)

        async def gen():
            while True:
                ev = await q.get()
                yield f"data: {json.dumps(ev.body(), allow_nan=False)}\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/skills/find")
    def find(q: str, _=Depends(viewer)):
        return [
            {"name": s.name, "subsystem": s.subsystem, "risk": s.risk, "score": round(sc, 3)}
            for s, sc in skills.find(q)
        ]

    @app.post("/approvals/{gid}/approve")
    def approve(gid: str, claims=Depends(approver)):
        try:
            g = approvals.approve(gid, claims["sub"])
        except ApprovalError as e:
            raise HTTPException(409, str(e))
        return {"id": g.id, "state": g.state(approvals.clock()).value}

    @app.post("/skills/invoke")
    def invoke_skill(body: dict, claims=Depends(operator)):
        name = body.get("name")
        args = body.get("args") or {}
        if not name:
            raise HTTPException(400, "name required")
        try:
            result = skills.invoke(name, args, caller=claims["sub"], grant_id=body.get("grant_id"))
        except KeyError:
            raise HTTPException(404, "unknown skill")
        except PermissionError as e:
            raise HTTPException(403, str(e))
        return {"ok": True, "result": result}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(_=Depends(viewer)):
        return METRICS.render()

    return app
