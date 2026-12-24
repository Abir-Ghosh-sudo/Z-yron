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
- [Phase 01 repository cleanup and PR merge order](phase-01-repository-cleanup.md)
- [Phase 02 decisions and acceptance](phase-02-architecture-decision.md)

## Scan flow

project → authorization → immutable scope snapshot → plan → deterministic policy gate → queued job → isolated execution → evidence collection → independent validation → findings → report.

## Runtime truth (2026-12-25)

The current deployment is a modular monolith with separate API, scan/outbox worker and RAG worker processes. Docker Compose starts the scan/outbox worker by default. The isolated sandbox worker remains opt-in under the `sandbox` profile and requires mTLS configuration. The only operational scan adapter registered in the planner is passive HTTP metadata inspection; active DAST and the advanced evidence endpoint ingest observations rather than generating exploit traffic.

The web workspace creates an immutable scope and queues an assessment. The current UI exposes the passive mode only. It does not yet provide the complete project-attestation → staging-scope → advanced-observation workflow. The advanced evidence endpoint requires an attested project and an immutable scope explicitly containing `staging`.

These are implementation facts, not target-state claims. The following capabilities remain incomplete and must not be represented as production-ready: sandbox dispatch from the normal scan executor, authenticated independent collector identity/signatures, active DAST adapters, end-to-end frontend integration for project authorization and advanced evidence, and full controlled-staging E2E coverage.

## Status discipline

Architecture documents define boundaries; the runtime status above describes what is actually wired. A catalogue entry, adapter contract, agent profile or UI card is not evidence that a live scanner/agent is executable. Unsupported coverage must remain explicit, and findings must remain potential until trusted independent verification exists.

See [Project Registry and Authorization Boundary](project-registry.md) for developer-owned project onboarding and its current trust limitations.

## Repository hygiene

The repository-wide open Draft PR dependency graph, stale-base findings, merge order and orphan-branch candidates are tracked in [Phase 01 — Repository Cleanup & Architecture Alignment](phase-01-repository-cleanup.md). Do not merge a dependency child before its parent, and do not delete an orphaned branch until its unique commits have been checked against current `main`.


- [Vulnerability intelligence and remediation knowledge graph](vulnerability-intelligence.md)
