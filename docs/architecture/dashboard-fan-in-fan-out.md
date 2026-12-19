# USOC Dashboard Fan-In / Fan-Out Architecture

- **Design baseline:** USOC-DASH-ARCH-001 v1.0
- **Owner:** USOC Technologies (proposed project owner)
- **Date:** 2026-12-17
- **State:** Established for engineering review; not deployed or certified.

## 1. Design decision

USOC SHELL is the logical integration boundary. All observations arrive through authenticated ingestion; the dashboard reads bounded, authorized projections rather than connecting directly to infrastructure. Command requests are routed through the governance plane; only authorized, scoped commands may reach an execution adapter. A receipt and independent verification close the loop. No direct dashboard-to-infrastructure execution path. The nine subsystems remain independently deployable.

```mermaid
flowchart TD
    S[Cloud / edge / network / identity / OT / applications] --> I[Authenticated ingress]
    I --> N[Normalize, validate, deduplicate]
    N --> B[USOC SHELL event backbone]
    B --> A[ACIE · AICEE · CSSSF · GEOS]
    B --> R[BENGAL · SERAPHIM · COHESION · Cyber Strike]
    A --> F[Correlation and operational state]
    R --> F
    F --> P[Authorized read projection]
    P --> D[USOC Dashboard]
    D --> Q[Scoped operator request]
    Q --> G[Governance and approval gate]
    F --> G
    G -->|ALLOW or scoped CONTAIN| C[Command router]
    G -->|HOLD or DENY| O[OEKP evidence]
    C --> T[Authorized target adapter]
    T --> V[Execution receipt and independent validation]
    V --> O
    V --> I
    B --> O
    O --> P
```

## 2. Subsystem responsibilities

| Subsystem | Fan-in (publish) | Fan-out (subscribe / bounded action) |
|---|---|---|
| ACIE | Observed and predicted state, anomaly scores, trust, data quality | Approved telemetry profiles, commissioning/retraining requests; advisory only, no autonomous execution |
| AICEE | Correlation, resources, forecasts, recommendations | Telemetry/assessment streams, authorized orchestration requests |
| SERAPHIM | Policy decisions, resilience and recovery assessments | Policy-context inputs and approved policy maintenance |
| BENGAL | Integrity and assurance attestations, evidence validity | Verification requests and evidence references |
| COHESION | Mission intent, protected assets, dependency and scope constraints | Mission-context changes subject to authorization |
| Cyber Strike | Isolated sandbox security validation evidence | Explicitly authorized isolated validation requests; never production-target execution by default |
| OEKP | Append-only evidence references, audit/validation state | All required decision and execution evidence; no execution authority |
| CSSSF | Exposure, security posture and risk signals | Authorized security posture updates and notifications |
| GEOS | Asset geography, spatial context, environmental information | Approved geospatial data refreshes |

*These are logical integration contracts, not asserted current implementations.*

## 3. Event and routing contract

Companion JSON Schema: `USOC_Dashboard_Event_Contract_v1.0.json`. Its routing manifest defines canonical topic names and which producer roles are eligible. The schema validates message structure only. Gateway and service identities must be authenticated separately; a producer name declared in payload is never proof of identity. Canonical serialization, signing, verification and key lifecycle require implementation before deployment.

| Stage | Topic | Consumption |
|---|---|---|
| Observation | `usoc.telemetry.raw` | Ingress normalization only |
| Normalized | `usoc.telemetry.normalized` | Eligible subsystem consumers by tenant/asset scope |
| Assessment | `usoc.subsystem.assessments` | Fusion, policy evaluators, evidence |
| Fusion | `usoc.intelligence.fused` | Read projection, policy evaluators |
| Request | `usoc.commands.requested` | Governance only |
| Decision | `usoc.policy.verdicts` | Command issuer, projection, evidence |
| Approval | `usoc.approvals.recorded` | Governance, projection, evidence |
| Authorized command | `usoc.commands.authorized` | Explicit target adapter only |
| Execution result | `usoc.commands.results` | Validation, projection, evidence |
| Validation | `usoc.validation.results` | Recovery/governance, projection, evidence |
| Sealed evidence | `usoc.evidence.sealed` | Authorized evidence consumers |
| Dashboard state | `usoc.dashboard.state` | Role-filtered read API |

Event IDs are unique and deduplicated per tenant and source. Correlation IDs connect a single operational case; causation IDs reference the immediate parent event. Source sequence numbers are monotonic within a source epoch and partition; epoch changes must be registered, not silently accepted. UTC timestamps carry observed and ingested times. Partition by tenant and entity where ordering matters; never assume global order. Reject invalid or non-finite telemetry, untrusted source identities, out-of-scope messages and replayed commands. Sensitive raw content remains behind access controls; dashboard projection exposes only required fields.

## 4. Governance and command lifecycle (normative)

1. Requests contain exact tenant, target, action, scope, correlation ID, request digest, and expiry.
2. BENGAL assurance → SERAPHIM policy/resilience → AICEE security → COHESION mission constraints → FinOps where relevant. Any applicable hard denial or missing/stale mandatory assurance blocks dispatch. Later stages cannot override earlier hard denials. FinOps cannot override security or mission constraints.
3. ALLOW authorizes eligibility, not execution. HOLD blocks execution pending evidence/approval. DENY blocks. CONTAIN authorizes only the explicitly scoped containment action, subject to approval and preconditions. No implicit expansion of authority.
4. Level-7 HITL approval is required for privileged, destructive, high-impact or out-of-policy changes. Emergency predefined containment requires a separately approved policy, bounded scope, expiration and immediate notification; it is not blanket bypass authority. Unknown risk class defaults to HOLD.
5. Approval is bound to exact request digest, actor, tenant, target scope and validity interval. Changes invalidate prior approval. Independent approver required for privileged actions. Re-evaluate on policy/evidence changes or expiry.
6. Dispatcher verifies current policy, signatures, scope, proof of approval or approved automation policy, expiry and idempotency. Persist dispatch intent and evidence using transactional outbox or equivalent. Adapter re-verifies claims, target, expiry and command identity, applies least privilege and rejects replays.
7. Record receipt separately from independent verification. A desired state change is not proof of operational success; compare independent observation to expected state. Timeout/partial/unknown results enter reconciliation; do not blindly retry non-idempotent commands. Rollback requires its own governed request or explicitly preapproved bounded recovery plan.

Lifecycle: `REQUESTED → EVALUATING → HOLD / DENIED / AUTHORIZED → DISPATCHED → ACKNOWLEDGED → SUCCEEDED / FAILED / OUTCOME_UNKNOWN → VERIFIED / VERIFICATION_FAILED / RECONCILIATION_REQUIRED`. Authorization or acknowledgement is never rendered as verification. Recovery separately records its approval and outcome.

## 5. Dashboard design contract

Primary layout: top operational summary; left fan-in source panel; center nine-subsystem topology plus correlated incident timeline; right fan-out command panel; bottom HITL decision queue and OEKP evidence drawer.

- **Fan-in:** source, authenticated/unknown status, freshness, lag, event count, rejection count, validation state; allow drill-down by asset, tenant and correlation ID.
- **Subsystem topology:** health, last heartbeat, input/output freshness, dependency state, deployed version and evidence link. Missing data must render UNKNOWN, not green.
- **Fan-out:** requested, held, denied, authorized, dispatched, acknowledged, failed, verified and outcome unknown as distinct states; show target, bounded requested action, expiry, evidence and receipt.
- **HITL:** compare proposed change and expected impact; display applicable policy decision, verification and approval requirements. Operators submit requests; approvers approve exact scope. No UI-generated command credentials.
- **OEKP:** searchable decision timeline, chain verification status, audit export subject to role and tenant scope. Never treat a hash or a local log as external attestation.
- **View update:** snapshot plus ordered cursor/deltas; reconnect resumes from cursor or reloads snapshot; show stale/partial when retention or freshness limits are exceeded. WebSocket authorization and tenant scoping on every subscription.

## 6. Resilience and security

Separate telemetry and command broker namespaces and ACLs. Service-specific identity, mTLS, short-lived credentials and server-side secret storage. No provider keys in browser, source control, events or application logs. Tenant isolation at ingress, streams, API, projections and evidence storage. Queue backpressure, bounded retries, dead-letter quarantine, circuit breakers and health monitoring. A telemetry outage marks operational state stale; governance or assurance outage must fail closed for new privileged actions. An audit persistence outage holds new high-impact dispatch. Redact secrets, apply retention by category, and bound payload size and rate. External AI model outputs are advisory and must never constitute approval or directly execute changes. Any eBPF/XDP verdict is a requested enforcement action until adapter receipt and independent verification exist.

## 7. Proposed engineering stack

Python/FastAPI and WebSocket read gateway; Kafka event backbone; gRPC/Protobuf typed internal interfaces; PostgreSQL durable decisions and outbox; Redis optional disposable cache; OPA/Rego policy evaluation; OIDC and service mTLS; OpenTelemetry and Prometheus observability; Kubernetes/Argo CD controlled deployment; adapter-specific enforcement, including eBPF/XDP where justified. These are design selections, not a deployed or vendor-certified stack.

## 8. Traceability / acceptance gate

| Requirement | Acceptance criterion | Evidence required |
|---|---|---|
| DASH-001 Fan-in | Each of 9 subsystem contracts validated; invalid/replayed and wrong-tenant input rejected | Contract + isolation tests |
| DASH-002 Projection | Role-filtered snapshot/delta recovery; offline/unverified displayed accurately | UI/integration tests |
| DASH-003 Governance | Hard denial cannot be overridden; missing approval or stale evidence holds dispatch | Policy matrix tests |
| DASH-004 Targeted fan-out | Only intended tenant/target consumes commands; expired, changed digest, forged and repeated commands rejected | Adapter integration tests |
| DASH-005 Execution trace | Request→decision→approval→dispatch→receipt→verification linked and independently verifiable | Evidence chain tests |
| DASH-006 Reliability | Restart, broker outage, duplicate delivery, disconnect, partial execution and rollback tested | Fault injection and controlled lab evidence |
| DASH-007 Secrets | Server-side secrets and no cross-tenant data exposure | Secret scan, authz tests, security review |
| DASH-008 Performance | Measure throughput, lag, projection freshness, command latency, recovery and resource use against approved workload targets | Repeatable benchmark and workload definition |
| DASH-009 Integration | ACIE real engine invoked with valid telemetry, not placeholder copying; all nine integration paths verified | End-to-end subsystem test evidence |

Traceability: mission need → capability → requirement ID → engineering issue → branch/commit/PR → test/security evidence → artifact → staging approval → operational validation. No issue is Done solely because code compiles. Capacity and latency targets remain unapproved until workload and deployment environment are defined.

## 9. Change control

This baseline records the agreed conceptual fan-in/fan-out design. Proposed mechanisms, topics and stack choices above are engineering decisions pending repository integration review. Preserve current repositories. Introduce implementation through a new approved branch and PR with a repository inventory and compatibility matrix; no direct overwrite or claimed production release. Keep persistent prompts, ADRs, versioned contracts and evidence in the approved project memory repository; no credentials in those records. Design verification is not implementation verification.

## 10. Baseline verification

Executed companion offline Python contract check: 16 test methods passed, including valid fixtures for all 12 event kinds, JSON Schema meta-validation, topic uniqueness and direct target routing, rejection of structurally invalid commands, missing authorization references, non-finite JSON literals with a strict decoder, invalid timestamp and missing verification evidence. These are structural checks only. No production services, live credentials, broker ACLs, signatures, database transactions, UI, throughput, or integration paths have been tested or deployed.
