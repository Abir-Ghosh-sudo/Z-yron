# ADR-001: Modular Monolith with Isolated Execution Workers

- **Status:** Accepted as the Phase 2 architecture baseline
- **Date:** 2026-12-19
- **Decision owners:** Z-yron maintainers

## Context

Z-yron already has a FastAPI backend with authentication/RBAC, PostgreSQL persistence, project registration, immutable scope policy, scan lifecycle records, agent registry, provider health, and SAST foundations. The repository also contains package directories for core, common, agents, orchestration, tools, sandbox, storage, intelligence, model gateway, and reports.

Splitting the system into microservices now would create deployment and operational overhead before stable domain contracts and package interfaces exist. Running tools in the API process, however, would collapse the security boundary and is not acceptable.

## Decision

Use a modular monolith for the control plane and isolate execution into separate worker/sandbox processes. REST, MCP, CLI, and UI are adapters over shared application use cases. Domain contracts are framework-neutral. Infrastructure dependencies are behind adapters.

## Consequences

Positive:
- Existing implementation is preserved.
- One authoritative policy and lifecycle serves all transports.
- Domain boundaries can be tested before deployment boundaries are split.
- Execution isolation remains an explicit architectural requirement.

Trade-offs:
- Import boundaries require discipline and automated checks.
- The API/control plane must not accidentally accumulate tool execution responsibilities.
- Worker messaging and deployment isolation are introduced incrementally.

## Rejected alternatives

- Microservices first: rejected because current domain interfaces and operational needs do not justify service fragmentation.
- All-in-one API process: rejected because tool execution must have separate resource and network controls.
- Independent MCP/CLI implementations: rejected because they would duplicate authorization and policy behavior.

## Revisit when

Revisit this ADR only when measured scaling, isolation, ownership, or availability requirements justify extracting a bounded context into a separate service. Extraction must preserve the same contracts and security invariants.
