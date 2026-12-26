# USOC Mesh — One-Pager

## What it is
**USOC Mesh** (Unified System Operations Center Agent Mesh) is an open, governance-first agent architecture for operating AI systems with accountable controls. It models AI operations as a mesh of governed subsystem coordinators that communicate over a typed message bus, wrapped in deterministic safeguards.

In plain terms: it’s a working reference for how AI systems can be run with clear rules, human oversight, and evidence you can audit.

## The problem
Most AI systems are deployed with capability first and governance bolted on later. That leaves gaps:
- Actions happen without a clear, enforceable policy decision point
- High-impact steps lack consistent human approval gates
- It’s hard to reconstruct *why* an agent acted after the fact
- “Trust us” replaces verifiable controls

## What USOC Mesh does differently
USOC Mesh puts governance in the execution path, not in a slide deck:

- **Deterministic policy gate** — policy decisions are explicit and enforceable (allow/hold/deny), not just prompts.
- **Human-in-the-loop approvals** — sensitive actions can require human authorization before execution.
- **Append-only evidence chain** — decisions and actions produce tamper-evident records for audit and review.
- **Typed message bus** — agents communicate through validated, typed contracts (not ad-hoc text).
- **Declared capability model** — a transparent inventory of subsystem roles/capabilities so the surface area is visible and routable.
- **Offline-verifiable demo/tests** — the core governance flow can run and be tested without external services.

## What exists today (this repo)
- 9 governed subsystem coordinators + platform “SHELL” infrastructure
- A declared inventory of 93 subsystem roles (100 logical agents total including SHELL roles)
- Policy engine, approval store, and append-only evidence chain
- CLI demos, health/diagnostics, and an offline benchmark for governance readiness
- Tests covering governance, approvals, evidence, and safety properties

See the project [README](../../README.md) and [architecture](../architecture.md) for details.

## What we’re building toward
A practical, open standard for governing AI operations:
- interoperable governance controls (policy, approvals, evidence) that teams can adopt
- reference implementations and conformance tests (“does this system meet the standard?”)
- playbooks for real-world verticals (e.g., finance, healthcare) with auditable workflows
- a community process for proposing, reviewing, and versioning the standard

## How to help
We need volunteers across engineering, security, policy, design, and community.

- **Builders:** implement adapters, integrations, and conformance tests
- **Security/governance:** threat model, policy patterns, audit requirements
- **Writers/designers:** docs, diagrams, onboarding, plain-language explainers
- **Community:** moderation, outreach, contributor support, partnerships

Start here: [VOLUNTEER_INTAKE.md](./VOLUNTEER_INTAKE.md)

## Project links
- Repo: https://github.com/lyfetyme-rgb/usoc-agent-mesh
- License: Business Source License 1.1 (see [LICENSE](../../LICENSE))

## A note on claims
USOC Mesh is a reference implementation and a growing project. It is **not** a claim that any system is “safe” by default. The goal is to make governance controls concrete, testable, and auditable.
