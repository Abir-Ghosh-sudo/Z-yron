# Phase 02 — Final Backend Architecture & Module Boundaries

Status: Architecture baseline defined; runtime implementation remains incremental.

## Decisions frozen
1. Modular monolith for domain/application logic; separate API, worker and sandbox processes.
2. PostgreSQL is durable truth; Redis is ephemeral coordination.
3. REST is versioned internal API; MCP is preferred external agent/tool interface; CLI supports operators; dashboard is optional.
4. All transports call shared application services.
5. Deterministic policy is authoritative; agents and tool output are untrusted.
6. Authorization and immutable scope are checked before queueing and immediately before execution.
7. Workers execute approved jobs; tools run in isolated sandboxes.
8. Delivery is at-least-once; attempt IDs, leases, fencing and idempotent writes prevent duplicate effects.
9. BYOAI is optional and never required for security controls.
10. Domain dependencies point inward; transport and infrastructure are adapters.

## Phase 1 findings carried forward
The repository has FastAPI, PostgreSQL migrations/persistence, auth/RBAC, project/scope/scan APIs, an agent registry and a security-testing catalogue. These are foundations, not proof of complete scan execution. Dedicated workers, enforced sandboxing, full DNS/SSRF controls, durable event dispatch and end-to-end evidence/report pipelines remain future work.

## Acceptance
- [x] Modules mapped to bounded contexts.
- [x] Control/execution planes documented.
- [x] Dependency direction and forbidden imports documented.
- [x] REST/MCP/CLI roles documented.
- [x] Ownership, lifecycle and authorization invariants documented.
- [x] Worker, sandbox, queue, event and tool contracts documented.
- [x] Agent and optional model trust boundaries documented.
- [x] Observability, failure and verification strategy documented.
- [ ] Runtime workers, sandbox and end-to-end pipeline implemented and verified later.

Next: Phase 03 — Environment & Dependency Management.
