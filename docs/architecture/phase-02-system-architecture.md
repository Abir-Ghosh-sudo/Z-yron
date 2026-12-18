# Phase 02 — Final System Architecture

**Status:** Architecture baseline for implementation phases 03–30  
**Product:** Z-yron — policy-governed, AI-assisted security assessment platform  
**Architecture style:** Modular monolith with isolated execution processes and multiple transport adapters

## 1. Architecture goals

1. Keep one authoritative security policy and one scan lifecycle regardless of whether a request arrives through REST, MCP, or CLI.
2. Separate the control plane (identity, projects, authorization, policy, planning, audit) from the execution plane (workers, tools, sandbox, evidence collection).
3. Treat every agent/model/tool output as untrusted input. Agents can propose; deterministic policy decides.
4. Make local and cloud deployment profiles use the same domain contracts and security invariants.
5. Keep core operation independent of any AI provider. BYOAI is optional and may be connected through provider adapters, MCP, or supported CLI integrations.
6. Preserve the existing FastAPI foundation and package layout. Do not duplicate project, auth, scope, scan, agent, or SAST modules.

## 2. System context

Developer/operator interfaces:
- Web UI
- REST API
- MCP client
- Z-yron CLI

All interfaces map to transport adapters, then to shared application use cases. The use cases coordinate identity/RBAC, project and authorization records, scope and policy, agent registry, scan orchestration, and persistence. Approved jobs are handed to isolated workers. Workers call allowlisted tools through sandbox controls, collect evidence, and return results for independent validation, findings, remediation, and reports.

Optional BYOAI providers connect only through the Model Gateway. Knowledge retrieval connects through the Intelligence interfaces. Neither model output nor retrieved content is authoritative for policy.

This is a logical view, not a claim that every box is implemented today.

## 3. Control plane and execution plane

### Control plane

Owns authenticated user identity, RBAC, project registration, authorization declarations, independent ownership proof, immutable scope creation, policy evaluation, scan requests, agent registration, configuration, and audit records.

The control plane may create a queued job. It must not execute arbitrary target traffic inside the API process.

### Execution plane

Consumes an approved, immutable job envelope. It revalidates authorization expiry and scope, resolves the permitted target set under policy, runs only allowlisted tools in an isolated worker, records bounded evidence, and returns results to the control plane.

Workers must not trust a client-supplied project ID, target, tool name, agent result, or scope snapshot without loading and validating the corresponding persisted records.

## 4. Bounded contexts and package ownership

| Context | Canonical owner | Responsibility |
|---|---|---|
| Domain contracts | packages/core | IDs, domain entities, value objects, lifecycle states, event contracts |
| Shared utilities | packages/common | typed errors, logging, config primitives, clocks, serialization helpers |
| Identity and access | apps/api/zyron_api/auth initially | authentication, token lifecycle, RBAC, permission dependencies, rate limits |
| Project registry | apps/api/zyron_api/projects and persistence/projects.py initially | owner-bound projects, authorization declarations, ownership proof |
| Scope and policy | apps/api/zyron_api/policy and scopes | immutable scope contract, deterministic allow/deny decisions |
| Scan lifecycle | apps/api/zyron_api/scans and persistence/scans.py initially | queue, status transitions, cancellation, execution handoff |
| Agent contracts | packages/agents and existing zyron_api/agents | agent identity, capabilities, input/output contracts |
| Orchestration | packages/orchestration | plans, dependencies, bounded task scheduling; no policy bypass |
| Security tools | packages/tools and existing security_testing | allowlisted scanners and analyzers behind typed adapters |
| Isolation | packages/sandbox | process/container boundary, resource limits, filesystem/network policy |
| Evidence and validation | packages/reports plus core contracts | evidence provenance, normalization, independent validation, report output |
| Persistence | packages/storage and current zyron_api/persistence | repositories, transactions, migrations, retention |
| Model integration | packages/model_gateway | optional BYOAI provider adapters; no mandatory provider |
| Knowledge | packages/intelligence | retrieval, ingestion, ranking, provenance; never authoritative for policy |
| Transport | apps/api, future apps/mcp, future apps/cli | protocol mapping only; invoke shared application use cases |

Existing API modules remain the working implementation until extraction has tests and a clear ownership boundary. A package README is a contract, not evidence that a package is fully implemented.

## 5. Dependency rules

Allowed direction:
- Transport adapters -> application use cases -> domain contracts.
- Application use cases -> domain contracts and repository/port interfaces.
- Infrastructure adapters -> implement repository, queue, provider, and tool ports.
- Orchestration -> agent/tool interfaces and application ports; it cannot decide authorization.
- Agents -> typed task context and approved capabilities; they cannot call persistence or open unrestricted network access directly.
- Model Gateway -> provider-specific SDKs; no other package imports provider SDKs directly.
- Tools -> explicit execution context and sandbox APIs; tools cannot widen scope.
- Reports -> validated findings/evidence contracts; reports cannot create findings from unsupported claims.

Forbidden:
- Domain/core importing FastAPI, HTTP request objects, PostgreSQL drivers, provider SDKs, UI code, or tool implementations.
- MCP or CLI reimplementing business rules.
- Agents calling arbitrary shell commands, arbitrary URLs, or database repositories.
- Tool adapters changing scope, authorization, RBAC, or policy state.
- RAG content, model output, or agent consensus overriding deterministic policy.
- A worker trusting a previously approved scope without rechecking persisted owner, project, expiry, and policy version.

## 6. Canonical assessment lifecycle

1. Authenticate principal and resolve permissions.
2. Register a project and bind it to its owner.
3. Record explicit authorization and independently verify project control where applicable.
4. Create an immutable scope bound to the verified project and authenticated owner.
5. Create a scan request referencing the persisted scope snapshot.
6. Build a plan from registered agent/tool capabilities.
7. Evaluate every proposed action through deterministic policy.
8. Require explicit approval for actions configured as approval-gated.
9. Dispatch a validated job envelope to an isolated worker.
10. Revalidate owner, project, authorization expiry, scope digest, target boundary, tool allowlist, and policy version in the worker.
11. Execute bounded tools and collect provenance-rich evidence.
12. Independently validate evidence before producing findings.
13. Generate remediation guidance and reports from validated findings.
14. Persist lifecycle transitions and audit events.

A queued scan is not a running scan. A plan is not authorization. A tool result is not a verified finding.

## 7. Security invariants

- Authorization first: no assessment action without an explicit, current authorization record.
- Ownership boundary: project and scope reads/writes are owner-isolated.
- Immutable scope: targets, ports, categories, rate limits, and expiry are frozen and integrity-checked.
- SSRF resistance: target resolution and connection decisions reject loopback, private, link-local, multicast, reserved, metadata, and disallowed address ranges; DNS is revalidated at execution and connection time to resist rebinding.
- Egress enforcement: workers have deny-by-default network egress and can reach only approved targets and required infrastructure.
- Least privilege: separate API, worker, database migration, and runtime identities.
- Sandboxing: tool processes have CPU, memory, time, filesystem, process, and network limits.
- Evidence first: every finding links to reproducible evidence, tool/version, scope, timestamps, and validation status.
- Auditability: authorization, scope, policy decisions, approvals, tool starts/stops, and finding transitions are append-only audit events.
- Secret hygiene: secrets are not placed in prompts, logs, findings, or source control.
- Fail closed: missing policy, unavailable authorization state, invalid scope, or uncertain target resolution blocks execution.

## 8. Transport architecture

### REST
FastAPI remains the initial HTTP adapter. It validates transport schemas, authenticates the caller, maps to application use cases, and serializes responses. It must not contain duplicate domain logic.

### MCP
MCP exposes a curated, versioned set of tools/resources. Every call maps to the same application use cases as REST. MCP identity is mapped to a Z-yron principal; MCP connectivity alone never grants scan permission.

### CLI
The CLI is an operator/developer client. It uses the same authenticated APIs or local application interface. It must not embed an alternate scanner implementation or bypass server-side policy.

### Web UI
The UI is a presentation client. It cannot make authorization or policy decisions. It displays scope, approvals, evidence, and lifecycle state returned by the backend.

## 9. Local and cloud deployment

Both deployment profiles share contracts and policy.

- Local: API, worker, queue, database, and sandbox services run on the user's machine or local network. Local deployment must preserve worker isolation; local does not mean unsandboxed.
- Cloud: API/control plane and execution workers are separately deployed. Workers run in isolated compute with restricted egress and short-lived job credentials.
- Hybrid: a local worker may connect to a cloud control plane only through authenticated, outbound-only job/result channels. No inbound public worker port is required.

Deployment topology may vary; identity, authorization, scope, policy, audit, and evidence contracts may not.

## 10. Persistence ownership

PostgreSQL is the source of truth for users, projects, authorization, ownership challenges, scope snapshots, scan lifecycle, agent metadata, audit events, findings, and approvals. Redis/Valkey may support ephemeral queues, locks, and rate limits but is not the authority for ownership or authorization state.

Migrations are ordered, forward-only, reviewed, and tested against a clean database and an upgrade from the previous supported schema. Runtime roles must not have schema-owner privileges.

## 11. API and event contract principles

- Version public REST routes under /api/v1.
- Use UUIDs for persisted entities and opaque IDs for immutable scope snapshots.
- Use explicit enums for lifecycle state, decision, severity, and evidence validation.
- Reject unknown request fields on security-sensitive commands.
- Use idempotency keys for externally retried commands that create jobs or mutate state.
- Include correlation ID, actor, project, scope snapshot, policy version, and timestamp in internal job/event envelopes where applicable.
- Never put raw secrets or challenge tokens in audit metadata.
- Treat event payloads as versioned contracts; unknown major versions are rejected.

## 12. Implementation status and extraction policy

The current repository already has a FastAPI modular foundation for auth/RBAC, project registry, scope, scans, agent hub, provider health, SAST, and PostgreSQL persistence. The Phase 1 branch adds project ownership proof and owner-bound scope persistence.

The package directories under packages/ currently include lightweight README contracts. They are not yet complete Python distributions. Do not move working code into placeholder packages merely to match the diagram. Extract one bounded context at a time, with compatibility adapters and tests.

## 13. Phase 2 exit criteria

- [x] Control plane and execution plane responsibilities documented.
- [x] Canonical package/module ownership documented.
- [x] Allowed and forbidden dependency directions documented.
- [x] REST, MCP, CLI, and UI transport rules documented.
- [x] Local, cloud, and hybrid deployment invariants documented.
- [x] Security invariants and canonical scan lifecycle documented.
- [x] Architecture review against existing runtime entry points and import boundaries documented in phase-02-repository-review.md.
- [x] Phase 3 dependency/environment plan aligned to these boundaries.
