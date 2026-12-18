# Architecture

Z-yron uses a **modular monolith for the control plane** with **separate isolated execution workers**. REST, MCP, CLI, and UI are transport adapters over shared application use cases. Deterministic policy is authoritative; agents and models may propose actions but cannot authorize or execute outside policy.

## Architecture documents

- [Phase 02 — Final System Architecture](phase-02-system-architecture.md): system context, control/execution planes, lifecycle, security invariants, transport and deployment profiles.
- [Module Boundaries](module-boundaries.md): package ownership, allowed/forbidden dependencies, current implementation map.
- [Shared Contracts](contracts.md): principal, project, scope, job, policy, evidence, finding, and event contracts.
- [Phase 02 Repository Review](phase-02-repository-review.md): actual runtime entry points, implemented-vs-planned status, import-boundary review, and Phase 3 prerequisites.
- [ADR-001 — Modular Monolith](decisions/ADR-001-modular-monolith.md): accepted architecture decision and alternatives.
- [Persistence Foundation](persistence.md): PostgreSQL schema and repository notes.
- [Project Registry](project-registry.md): project onboarding and authorization boundary.
- [Project Ownership Verification](../security/project-ownership-verification.md): proof-of-control and owner-bound scope rollout.

## Canonical assessment lifecycle

Project → explicit authorization → ownership verification → immutable scope → scan request → plan → deterministic policy gate → isolated worker → allowlisted tools → evidence → independent validation → findings → remediation/report.

A queued scan is not a running scan. A plan is not authorization. A tool result is not a verified finding.

## Architecture decision

Keep the current FastAPI backend as the initial control-plane implementation. Extract bounded contexts into packages only when their contracts, tests, compatibility adapters, and dependency direction are established. Do not create microservices or duplicate modules merely to fill out the package tree.

See [Phase 02](phase-02-system-architecture.md) for the complete architecture and exit criteria.
