# Architecture

Z-yron uses a modular monolith for domain/application logic with separate API, worker and sandbox processes. The control plane owns identity, project ownership, authorization, immutable scope, policy decisions and audit records. The execution plane runs only approved tools in isolated sandboxes. Agent outputs are proposals; deterministic policy is authoritative.

## Architecture baseline

- [System context](system-context.md)
- [Deployment topology](deployment-topology.md)
- [Module boundaries](module-boundaries.md)
- [Dependency rules](dependency-rules.md)
- [API and transport boundary](api-boundary.md)
- [Data ownership](data-ownership.md)
- [Scan lifecycle](scan-lifecycle.md)
- [Authorization boundary](authorization-boundary.md)
- [Worker and sandbox execution](worker-execution.md)
- [Queue contract](queue-contract.md)
- [Internal event envelope](event-contract.md)
- [Agent contract](agent-contract.md)
- [Tool adapter contract](tool-adapter-contract.md)
- [Optional model gateway](model-gateway-boundary.md)
- [MCP boundary](mcp-boundary.md)
- [Secrets and configuration](secrets-and-configuration.md)
- [Observability](observability.md)
- [Failure and retry policy](failure-and-retry-policy.md)
- [Architecture verification](testing-strategy.md)
- [Phase 02 decisions and acceptance](phase-02-architecture-decision.md)

## Scan flow

project → authorization → immutable scope snapshot → plan → deterministic policy gate → queued job → isolated execution → evidence collection → independent validation → findings → report.

## Status discipline

These documents define target contracts and boundaries. Existing API/auth/persistence/project/scope/scan components are foundations at different maturity levels. They do not imply that workers, sandbox enforcement, full DNS/SSRF enforcement, durable event dispatch or the end-to-end scan pipeline are complete.

See [Project Registry and Authorization Boundary](project-registry.md) for developer-owned project onboarding and its current trust limitations.
