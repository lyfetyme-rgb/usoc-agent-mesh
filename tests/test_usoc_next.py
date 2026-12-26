import asyncio, threading, time, jwt, httpx, pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from usoc.core.events import Event
from usoc.core.keys import KeyRing, KeyRecord, dev_keyring
from usoc.core.metrics import Metrics
from usoc.core.resilience import CircuitBreaker, CircuitOpen, retry
from usoc.shell.broker import Admission, AdmissionError, Reject, InMemoryBroker, InMemoryReplayStore
from usoc.hitl.approvals import ApprovalService, ApprovalError
from usoc.oekp.ledger import Ledger, LedgerCorrupt, LedgerLocked
from usoc.oekp.memory import ProjectMemory
from usoc.skills.registry import Skill, SkillRegistry
from usoc.acie.telemetry import TelemetryPipeline
from usoc.llm.clients import OpenAIClient, AnthropicClient, Coordinator
from usoc.subsystems.catalog import build_all, HttpConnector
from usoc.iam.auth import JWTVerifier
from usoc.dashboard.app import create_app

RING, KEYS = dev_keyring("acie", "oekp", "cohesion")

def mk(source="acie", topic="acie.x", **kw):
    k, kid = KEYS[source]
    return Event(topic, source, kw.pop("payload", {}), **kw).sign(k, kid)

def adm(**kw):
    return Admission(RING, {"acie": ("acie",), "cohesion": ("cyberstrike",)}, metrics=Metrics(), **kw)

def ledger(tmp_path, name="l.jsonl"):
    k, kid = KEYS["oekp"]
    return Ledger(tmp_path / name, k, kid)

# ---------- SHELL admission ----------

def test_admission_rejections_are_precise_and_counted():
    a = adm(); e = mk(); a.admit(e)
    for ev, reason in [(e, Reject.REPLAY), (mk(topic="seraphim.x"), Reject.ACL), (mk(topic="acie_evil.x"), Reject.ACL),
                       (mk(ts=time.time() - 999), Reject.EXPIRED), (mk(ts=time.time() + 999), Reject.FUTURE),
                       (mk(ttl=10_000), Reject.TTL), (mk(v=99), Reject.SCHEMA)]:
        with pytest.raises(AdmissionError) as ei: a.admit(ev)
        assert ei.value.reason is reason, (reason, ei.value)
    assert a.metrics.get("usoc_admission_rejected_total", reason="replay", source="acie") == 1

def test_tamper_and_key_binding():
    a = adm(); e = mk(); e.payload["x"] = 1
    with pytest.raises(AdmissionError) as ei: a.admit(e)
    assert ei.value.reason is Reject.SIG
    k, kid = KEYS["cohesion"]                       # valid key, but claims to be "acie" -> kid/source binding stops spoofing
    spoof = Event("acie.x", "acie", {}).sign(k, kid)
    with pytest.raises(AdmissionError) as ei: a.admit(spoof)
    assert ei.value.reason is Reject.KEY and "kid_source_mismatch" in str(ei.value)

def test_key_rotation_and_revocation():
    now = time.time(); old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = KeyRing([KeyRecord("a-1", "acie", old.public_key(), not_after=now + 5), KeyRecord("a-2", "acie", new.public_key(), not_before=now - 5)])
    a = Admission(ring, {"acie": ("acie",)}, metrics=Metrics())
    a.admit(Event("acie.x", "acie", {}).sign(old, "a-1")); a.admit(Event("acie.x", "acie", {}).sign(new, "a-2"))   # overlap window
    ring.revoke("a-1", at=now - 1)
    with pytest.raises(AdmissionError, match="revoked"): a.admit(Event("acie.x", "acie", {}).sign(old, "a-1"))

def test_replay_store_fails_closed_and_expires():
    t = [1000.0]; s = InMemoryReplayStore(capacity=2, clock=lambda: t[0])
    assert s.add_if_new("a", 1010) and s.add_if_new("b", 1010) and not s.add_if_new("a", 1010)
    from usoc.shell.broker import ReplayStoreSaturated
    with pytest.raises(ReplayStoreSaturated): s.add_if_new("c", 1010)      # NOT silently evicted
    t[0] = 1011; assert s.add_if_new("c", 1100)                             # window closed -> space reclaimed

def test_unauthenticated_traffic_cannot_fill_replay_store():
    a = adm(replay=InMemoryReplayStore(capacity=1)); bad = mk(); bad.payload["x"] = 1
    for _ in range(5):
        with pytest.raises(AdmissionError): a.admit(bad)
    a.admit(mk())                                                           # store still has room

async def test_broker_drops_slow_consumer_not_publisher():
    m = Metrics(); b = InMemoryBroker(adm(), metrics=m); b.subscribe("acie", maxsize=1)
    await b.publish(mk()); await b.publish(mk())
    assert m.get("usoc_broker_dropped_total", reason="slow_consumer") == 1

# ---------- Evidence ledger ----------

def test_ledger_detects_tamper_gap_and_torn_write(tmp_path):
    L = ledger(tmp_path); [L.append("x", {"a": i}) for i in range(3)]; assert L.verify(RING) == 3; L.close()
    p = tmp_path / "l.jsonl"; good = p.read_bytes()
    tampered = good.replace(b'"a":1', b'"a":9', 1)
    assert tampered != good
    p.write_bytes(tampered); L = ledger(tmp_path)
    with pytest.raises(LedgerCorrupt, match="seq 1: content altered"): L.verify(RING)
    L.close(); lines = good.splitlines(keepends=True); p.write_bytes(lines[0] + lines[2]); L = ledger(tmp_path)
    with pytest.raises(LedgerCorrupt, match="sequence gap"): L.verify(RING)
    L.close(); p.write_bytes(good + b'{"seq": 3, "partial')
    with pytest.raises(LedgerCorrupt, match="torn tail"): ledger(tmp_path)

def test_ledger_single_writer_and_recovery(tmp_path):
    L = ledger(tmp_path); L.append("x", {})
    with pytest.raises(LedgerLocked): ledger(tmp_path)
    head = L.head; L.close(); L2 = ledger(tmp_path)
    assert L2.head == head and L2.append("x", {})["seq"] == 1 and L2.verify(RING) == 2

def test_ledger_concurrent_appends(tmp_path):
    L = ledger(tmp_path)
    ts = [threading.Thread(target=lambda: [L.append("x", {}) for _ in range(50)]) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]; assert L.verify(RING) == 400

# ---------- HITL ----------

def test_grants_are_single_use_scoped_and_two_person(tmp_path):
    t = [1000.0]; s = ApprovalService(clock=lambda: t[0]); g = s.request("cyberstrike.run", "sbx", "alice", risk="critical", ttl=60)
    with pytest.raises(ApprovalError, match="self_approval"): s.approve(g.id, "alice")
    s.approve(g.id, "bob")
    with pytest.raises(ApprovalError, match="duplicate"): s.approve(g.id, "bob")
    with pytest.raises(ApprovalError, match="grant_pending"): s.consume(g.id, "cyberstrike.run", "sbx", "svc")
    s.approve(g.id, "carol")
    with pytest.raises(ApprovalError, match="scope_mismatch"): s.consume(g.id, "cyberstrike.run", "prod", "svc")
    s.consume(g.id, "cyberstrike.run", "sbx", "svc")
    with pytest.raises(ApprovalError, match="grant_consumed"): s.consume(g.id, "cyberstrike.run", "sbx", "svc")   # no replay
    g2 = s.request("a", "s", "alice", ttl=10); s.approve(g2.id, "bob"); t[0] += 11
    with pytest.raises(ApprovalError, match="grant_expired"): s.consume(g2.id, "a", "s", "svc")

def test_approval_state_survives_restart_and_fails_closed(tmp_path):
    L = ledger(tmp_path); s = ApprovalService(L); g = s.request("a", "s", "alice"); s.approve(g.id, "bob"); s.consume(g.id, "a", "s", "svc")
    g2 = s.request("a", "s", "alice"); s.approve(g2.id, "bob"); L.close()
    s2 = ApprovalService.from_ledger(ledger(tmp_path))
    with pytest.raises(ApprovalError, match="grant_consumed"): s2.consume(g.id, "a", "s", "svc")   # spent before restart
    s2.consume(g2.id, "a", "s", "svc")                                                             # still valid after restart
    L3 = s2.ledger; L3.close(); s3 = ApprovalService(L3)     # closed ledger: write fails -> state must NOT change
    with pytest.raises(Exception): s3.request("a", "s", "alice")
    assert not s3.grants

# ---------- Resilience & connectors ----------

async def test_circuit_breaker_lifecycle():
    t = [0.0]; cb = CircuitBreaker(2, 10, trip_on=(ValueError,), clock=lambda: t[0])
    async def bad(): raise ValueError
    async def ok(): return 1
    for _ in range(2):
        with pytest.raises(ValueError): await cb.call(bad)
    assert cb.state == "open"
    with pytest.raises(CircuitOpen): await cb.call(ok)
    t[0] = 11; assert cb.state == "half_open"
    with pytest.raises(ValueError): await cb.call(bad)         # failed probe re-opens immediately
    assert cb.state == "open"; t[0] = 22; assert await cb.call(ok) == 1 and cb.state == "closed"

async def test_retry_backoff_is_jittered_and_bounded():
    sleeps, n = [], [0]
    async def flaky():
        n[0] += 1
        if n[0] < 3: raise ValueError
        return "ok"
    async def sl(d): sleeps.append(d)
    assert await retry(flaky, attempts=3, base=1, cap=1.5, retry_on=(ValueError,), sleep=sl, rng=lambda: 1.0) == "ok"
    assert sleeps == [1.0, 1.5]

async def test_connector_retries_5xx_with_stable_idempotency_key(monkeypatch):
    monkeypatch.setenv("USOC_GEOS_URL", "http://geos"); seen = []
    def h(req):
        seen.append(req.headers["idempotency-key"]); return httpx.Response(503 if len(seen) < 3 else 200, json={"ok": True})
    async def nosleep(_): pass
    c = HttpConnector("geos", httpx.MockTransport(h), sleep=nosleep)
    assert await c.post("/ingest", {}, idempotency_key="evt-1") == {"ok": True}
    assert seen == ["evt-1"] * 3

async def test_connector_4xx_does_not_trip_breaker(monkeypatch):
    monkeypatch.setenv("USOC_GEOS_URL", "http://geos")
    c = HttpConnector("geos", httpx.MockTransport(lambda r: httpx.Response(400)))
    for _ in range(10):
        with pytest.raises(httpx.HTTPStatusError): await c.post("/ingest", {}, "k")
    assert c.breaker.state == "closed"

# ---------- Cyber Strike gating ----------

async def test_cyberstrike_scope_grant_and_single_use(monkeypatch):
    monkeypatch.setenv("USOC_CYBERSTRIKE_SANDBOX_SCOPES", "sbx-1")
    ap = ApprovalService(); cs = build_all(ap)["cyberstrike"]
    with pytest.raises(PermissionError, match="scope"): await cs.handle(Event("cyberstrike.run", "cohesion", {"target": "prod-db"}))
    e = Event("cyberstrike.run", "cohesion", {"target": "sbx-1"})
    with pytest.raises(PermissionError, match="grant"): await cs.handle(e)
    g = ap.request("cyberstrike.run", "sbx-1", "bob"); ap.approve(g.id, "alice"); e.payload["grant_id"] = g.id
    assert (await cs.handle(e))["status"] == "degraded"
    with pytest.raises(PermissionError, match="consumed"): await cs.handle(e)           # same grant cannot be reused

# ---------- Skills / telemetry / LLM / dashboard ----------

def test_skills_rank_and_single_use_gate(tmp_path):
    ap = ApprovalService(); r = SkillRegistry(ap, ledger(tmp_path))
    r.register(Skill("map_assets", "list geospatial assets in an environment", "geos", lambda **k: "ok", ("asset",)))
    r.register(Skill("run_probe", "sandbox exploit probe", "cyberstrike", lambda **k: "ran", risk="high"))
    assert r.find("geospatial assets")[0][0].name == "map_assets" and r.invoke("map_assets", {}, "bob") == "ok"
    with pytest.raises(PermissionError): r.invoke("run_probe", {"scope": "sbx"}, "bob")
    g = ap.request("skill.run_probe", "sbx", "bob"); ap.approve(g.id, "alice")
    assert r.invoke("run_probe", {"scope": "sbx"}, "bob", g.id) == "ran"
    with pytest.raises(PermissionError): r.invoke("run_probe", {"scope": "sbx"}, "bob", g.id)

def test_telemetry_alerts_only_on_outlier():
    import random; random.seed(1); t = TelemetryPipeline(); benign = [random.gauss(100, 5) for _ in range(500)]
    thr = t.calibrate({"pps": benign}, 0.01)
    for v in benign[:100]: t.ingest("pps", v)
    assert t.ingest("pps", 100) is None and t.ingest("pps", 400)["score"] > thr

async def test_llm_coordinator_and_memory(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "k1"); monkeypatch.setenv("ANTHROPIC_API_KEY", "k2")
    def h(req):
        if "openai" in str(req.url.host):
            return httpx.Response(200, json={"choices": [{"message": {"content": "gpt hi"}}]})
        return httpx.Response(200, json={"content": [{"type": "text", "text": "claude hi"}]})
    t = httpx.MockTransport(h); mem = ProjectMemory(ledger(tmp_path))
    out = await Coordinator([OpenAIClient(t), AnthropicClient(t)], mem).ask_all("status of SHELL?")
    assert out["openai"]["answer"] == "gpt hi" and out["claude"]["answer"] == "claude hi" and len(mem.search("SHELL status")) == 2

def test_dashboard_authz_and_metrics():
    ver = JWTVerifier(dev_secret="s" * 32); b = InMemoryBroker(adm()); ap = ApprovalService()
    c = TestClient(create_app(b, build_all(ap), ap, SkillRegistry(ap), ver))
    tok = lambda roles, sub="u": {"Authorization": "Bearer " + jwt.encode({"sub": sub, "roles": roles}, "s" * 32, algorithm="HS256")}
    assert c.get("/subsystems").status_code == 401 and c.get("/subsystems", headers=tok(["x"])).status_code == 403
    assert len(c.get("/subsystems", headers=tok(["viewer"])).json()) == 13
    g = ap.request("a", "s", "alice")
    assert c.post(f"/approvals/{g.id}/approve", headers=tok(["approver"], "alice")).status_code == 409   # self-approval
    assert c.post(f"/approvals/{g.id}/approve", headers=tok(["approver"], "bob")).json()["state"] == "approved"
    assert c.get("/metrics", headers=tok(["viewer"])).status_code == 200
