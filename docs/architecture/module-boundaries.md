# Module Boundaries

This document is the source of truth for code ownership and import direction. The target architecture is a modular monolith with isolated execution processes. Package extraction is incremental; the current FastAPI modules remain canonical until a tested extraction replaces them.

## Ownership matrix

| Module/package | Owns | Must not own |
|---|---|---|
| packages/core | domain IDs, entities, value objects, lifecycle and event contracts | HTTP, SQL drivers, provider SDKs, shell execution |
| packages/common | logging, typed errors, config primitives, clocks, serialization | domain workflows or authorization decisions |
| apps/api/zyron_api/auth | authentication, refresh/access token lifecycle, RBAC, rate limiting | project-specific policy or scanner execution |
| apps/api/zyron_api/projects | project API schemas, registration and ownership-verification routes | DNS/network scanning or arbitrary repository cloning |
| apps/api/zyron_api/policy | deterministic scope validation and immutable scope creation | agent/model-based authorization |
| apps/api/zyron_api/scopes | scope transport and use-case orchestration | separate scope rules or bypass paths |
| apps/api/zyron_api/scans | scan lifecycle API and queue request mapping | in-process execution of tools |
| apps/api/zyron_api/agents | agent profiles, capabilities, registry and API contracts | unrestricted execution or final policy decisions |
| packages/orchestration | dependency graphs, planning, scheduling and retries | authorization, scope mutation, policy overrides |
| apps/api/zyron_api/security_testing | current SAST catalogue, analysis and API contracts | live target execution or unbounded network access |
| packages/tools | typed adapters for approved tools | target selection or scope expansion |
| packages/sandbox | isolated process/container execution and resource enforcement | project ownership or user identity authority |
| packages/storage | repository interfaces and infrastructure implementations | business policy |
| apps/api/zyron_api/persistence | current PostgreSQL repository adapters and audit writes | HTTP response schemas |
| packages/model_gateway | optional provider/CLI model adapters and normalized model calls | policy decisions or required application boot dependency |
| packages/intelligence | ingestion, retrieval, ranking and provenance | source-of-truth authorization or verified findings |
| packages/reports | finding/evidence presentation and export formats | inventing evidence or changing severity without validation |
| apps/mcp (future) | MCP transport mapping | independent business logic |
| apps/cli (future) | command parsing and client workflow | scanner/policy reimplementation |
| frontend app | presentation and user interaction | authorization enforcement or direct database access |

## Dependency direction

Transport adapters call application use cases. Application use cases depend on domain contracts and ports. Infrastructure adapters implement ports. Domain contracts must not import transport or infrastructure frameworks.

## Cross-cutting rules

1. One policy engine: REST, MCP, CLI, workers, and UI must not fork authorization or scope logic.
2. One scan lifecycle: transport adapters map commands into the same lifecycle use cases.
3. No agent privilege escalation: an agent receives only the capabilities explicitly granted to its task.
4. No direct provider SDK imports outside Model Gateway.
5. No direct shell/network from agents: all execution flows through approved tool adapters and sandbox controls.
6. Persistence is owner-aware: every project/scope/scan repository method accepts or derives authenticated owner context.
7. Audit at use-case boundaries: record actor, action, resource, outcome, and correlation metadata without secrets.
8. Optional AI: API startup and non-AI workflows must work when no model provider is configured.
9. No placeholder extraction: a README-only package does not justify moving live code before its public contract and tests exist.
10. Compatibility adapters: when code moves, keep old imports/routes stable until callers are migrated and integration tests pass.

## Current implementation map

- API entry point: apps/api/zyron_api/main.py
- Auth/RBAC: apps/api/zyron_api/auth/
- Projects and ownership proof: apps/api/zyron_api/projects/
- Scope policy: apps/api/zyron_api/policy/scope.py
- Scope transport: apps/api/zyron_api/scopes/router.py
- Scan lifecycle: apps/api/zyron_api/scans/router.py
- Agent Hub: apps/api/zyron_api/agents/
- SAST: apps/api/zyron_api/security_testing/
- Persistence: apps/api/zyron_api/persistence/
- Existing package contracts: packages/*/README.md

## Change control

A module boundary may change only when the change includes:
- a named owner and public interface;
- a dependency/import review;
- unit and integration tests;
- migration/compatibility notes if public interfaces move;
- updated architecture documentation;
- a CI run proving the new boundary works.
