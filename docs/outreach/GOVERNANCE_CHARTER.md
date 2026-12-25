# USOC Mesh Governance Charter (Draft)

**Status:** Draft for community review  
**Version:** 0.1  
**Date:** 2026-12-25

## 1. Purpose
USOC Mesh exists to make AI governance **operational**: not just principles, but enforceable controls that run in the execution path.

This charter defines the principles, roles, and process for evolving USOC Mesh as an open reference implementation and a candidate standard for governed AI operations.

## 2. The problem we are solving
As AI systems gain the ability to take real actions, organizations need controls that answer:
- **Who/what allowed this action?** (policy)
- **Who approved it?** (human accountability)
- **What happened, and can we prove it?** (evidence)
- **What was the scope and blast radius?** (bounded contracts/permissions)

USOC Mesh aims to make these answers verifiable by default.

## 3. Core principles

### P1. Governance in the execution path
Policy checks, approvals, and evidence capture must be enforced by the system at runtime — not only documented in policy manuals.

### P2. Fail closed
When authorization, policy, identity, or evidence integrity is missing or invalid, the system must refuse or hold the action (not silently proceed).

### P3. Human accountability for high-impact actions
AI may assist, but humans remain accountable. High-impact or irreversible actions require explicit human approval with a clear decision record.

### P4. Least privilege and bounded scope
Agents/tools operate with the minimum permissions needed, explicit scopes, time bounds, and auditable identities.

### P5. Evidence by default
Decisions and actions produce tamper-evident, append-only records sufficient for audit, incident review, and replay.

### P6. Separation of duties
Planning, execution, security review, assurance, and approval are distinct responsibilities. No single component should both propose and unilaterally authorize high-risk actions.

### P7. Transparency and inspectability
Capabilities, message contracts, policies, and decision outcomes should be inspectable. Claims must be backed by tests or evidence.

### P8. Safety over speed
When there is a tradeoff, prefer the safer, reviewable path. "Move fast" does not override governance controls.

### P9. Privacy and data minimization
Collect and expose only the data needed. Protect secrets and sensitive data; redact where appropriate; respect classification.

### P10. Open, testable standard
The standard should be public, versioned, and verifiable through conformance tests. Anyone should be able to implement and test it.

## 4. What “the standard” means (scope)

The USOC Mesh standard aims to define:

1. **Governance controls**
   - Policy decision model (allow / hold / deny) and required context
   - Human approval gates and escalation rules
   - Evidence schema, integrity guarantees, and retention expectations

2. **Interfaces & contracts**
   - Typed message/envelope requirements (identity, correlation, deadlines, classification, etc.)
   - Capability/role declaration format

3. **Conformance**
   - A test suite that verifies required behaviors (fail-closed, approval enforcement, evidence integrity, etc.)
   - Levels/profiles for different risk domains (e.g., general, finance, healthcare)

4. **Operational playbooks**
   - Reference workflows and mappings for common high-stakes use cases

**Non-goals (for now):**
- Declaring any AI system “safe” or “aligned” in general
- Mandating a single model/provider
- Replacing legal/regulatory compliance programs (the standard should support them)

## 5. Governance model (how decisions are made)

### 5.1 Roles
- **Maintainers:** steward the repo, review/merge changes, cut releases, uphold this charter.
- **Contributors:** anyone submitting issues, docs, tests, code, or reviews.
- **Reviewers (subject-matter):** volunteers with security/policy/domain expertise who review relevant changes.
- **Steering group (to be formed):** a small group representing engineering, security, policy, and community to guide roadmap and standard versions.

### 5.2 Decision process
- **Day-to-day changes:** lazy consensus via PR review. At least 1 maintainer approval; 2 approvals for sensitive areas (policy, approvals, evidence, security, crypto, release).
- **Significant changes:** open an RFC (issue or `docs/rfcs/` proposal) describing the problem, design, risks, and alternatives. Minimum 5-day comment window.
- **Standard versions:** steering group approves releases of the standard/spec and conformance criteria with a public changelog.
- **Disagreements:** seek consensus first; if blocked, maintainers decide with documented rationale. For governance/safety disputes, prefer the fail-closed option.

### 5.3 Transparency
- Decisions happen in public issues/PRs whenever possible.
- Meeting notes (if any) are published.
- Conflicts of interest should be disclosed.

## 6. Contribution process

1. **Find or open an issue** describing the problem or proposal.
2. **Discuss** approach (especially for policy/security/evidence changes).
3. **Submit a PR** that is small, scoped, and testable.
4. **Review**: address feedback; ensure tests pass (`python -m pytest -q`).
5. **Merge** by a maintainer per the rules above.

### Requirements
- Follow [CONTRIBUTING.md](../../CONTRIBUTING.md) and the CLA.
- No secrets, private keys, or personal data in contributions.
- Changes to governance behavior must include tests.
- Security issues should be reported per [SECURITY.md](../../SECURITY.md) (do not open public exploit details).

## 7. Conformance & versioning (draft)
- **Spec versioning:** semantic versioning for the standard (`v0.x` while evolving).
- **Conformance profiles:** 
  - *Core*: policy gate + approvals + evidence integrity + fail-closed behavior
  - *Domain profiles*: additional controls for finance/healthcare/etc.
- **Evidence of conformance:** passing the conformance test suite + published audit artifacts.

## 8. Code of conduct & community expectations
We expect respectful, constructive collaboration. Harassment and bad-faith behavior are not acceptable.
- A formal CODE_OF_CONDUCT.md should be adopted by maintainers (recommended: Contributor Covenant).
- Until then, the Working Agreements in [VOLUNTEER_INTAKE.md](./VOLUNTEER_INTAKE.md) apply.

## 9. Security & responsible disclosure
- Report vulnerabilities privately per [SECURITY.md](../../SECURITY.md).
- Do not weaponize or publish exploit details before a fix is available.
- Prefer designs that fail closed and minimize blast radius.

## 10. Licensing
The project is licensed under the Business Source License 1.1 (see [LICENSE](../../LICENSE)). Contributions are accepted under the CLA.

## 11. Initial roadmap (proposed)
- [ ] Form a small steering group (eng/security/policy/community)
- [ ] Define “Core Conformance” checklist + tests
- [ ] Publish threat model for the policy/approval/evidence path
- [ ] Ship 2 reference vertical workflows with tests (finance, healthcare)
- [ ] Write an adoption guide (“how to integrate USOC controls into your agent system”)
- [ ] Establish RFC process and release cadence

## 12. Call for volunteers
We need builders, security reviewers, policy thinkers, writers, and organizers.
Start here: [VOLUNTEER_INTAKE.md](./VOLUNTEER_INTAKE.md)

---
*This is a draft. The point is to make governance real, testable, and accountable. Critique and PRs are welcome.*
