# Phase 02 — Existing Repository Architecture Review

**Reviewed against:** current main branch plus the Phase 1 ownership/scope branch used as the base of this architecture work.  
**Purpose:** distinguish implemented runtime from planned boundaries so documentation does not overstate readiness.

## Runtime entry points

| Area | Current evidence | Status |
|---|---|---|
| FastAPI control plane | apps/api/zyron_api/main.py composes health, auth, scope, scan, Agent Hub, project, provider-health, and source-analysis routers | Implemented foundation |
| Authentication/RBAC | apps/api/zyron_api/auth/ | Implemented foundation; retain as canonical API auth boundary |
| Project registry | apps/api/zyron_api/projects/ and persistence/projects.py | Implemented foundation; Phase 1 branch adds ownership challenge flow |
| Scope policy | apps/api/zyron_api/policy/scope.py | Deterministic immutable scope contract; currently uses Pydantic in the API package |
| Scan lifecycle | apps/api/zyron_api/scans/ and persistence/scans.py | Queue metadata, read/list, and queued cancellation; no execution worker is connected |
| Agent Hub | apps/api/zyron_api/agents/ | Registration, token hash, heartbeat, revocation, and profile registry; not a full multi-agent runtime |
| MCP | Adapter descriptor lists MCP; separate MCP server implementation is not present in the main runtime tree | Planned transport; do not claim live MCP server availability from the descriptor alone |
| CLI | apps/cli contains package scaffold and README | Planned transport; no command implementation yet |
| Worker | apps/worker contains package scaffold and README | Planned execution process; no job consumer or scan runner yet |
| SAST | apps/api/zyron_api/security_testing/ | Static source analysis only; technique catalogue is not equivalent to full DAST/API coverage |
| Web UI | apps/web/README.md states command surface uses illustrative status/activity data | Presentation preview; not live scan state |
| Persistence | apps/api/zyron_api/persistence/ and infra/postgres/ | PostgreSQL repositories and ordered SQL migrations; connections currently opened per operation |
| Shared packages | packages/* currently have README-level contracts | Architecture placeholders/contracts; not all are installable implementations |

## Import and dependency review

- apps/api/zyron_api/main.py is the FastAPI composition root and imports transport routers. This is the expected outermost layer.
- Router modules depend on auth dependencies, Pydantic request/response schemas, persistence adapters, and policy functions. This is acceptable for the current API adapter but should be separated into application use cases before adding MCP/CLI implementations.
- The current scope policy module is deterministic and has no scanner/network execution code, but it uses Pydantic. The future packages/core contract should be framework-neutral; extraction should happen only with compatibility tests.
- Persistence modules import psycopg and database configuration. Those imports must remain in infrastructure adapters and must not flow into domain contracts.
- Agent registry profiles are deterministic metadata. Adapter descriptors describe supported protocol labels; they are not concrete protocol transports.
- The current scan repository creates queue records only. The API does not yet hand jobs to a worker.
- No evidence was found in the reviewed runtime entry points that MCP, CLI, or worker processes are wired into main.py. They must be introduced as separate adapters/processes, not imported into the API composition root as tool runners.

## Phase 1 dependencies

The Phase 1 branch is the prerequisite base for this Phase 2 documentation branch. It adds:
- independent proof-of-control challenge flows for public GitHub repositories and DNS TXT records;
- digest-only, expiring ownership challenge persistence;
- owner-bound project ownership state;
- project-bound, owner-scoped scope snapshot persistence and read checks;
- scope creation checks against verified project targets.

Phase 1 CI has previously reported 93 passing tests and Ruff lint success on the updated commit, while the changed-test Ruff formatting check required two formatting corrections. The final rerun on the latest formatting commit must be green before Phase 1 is considered CI-verified.

## Phase 3 environment/dependency decisions

Phase 3 should:
1. Keep the root uv workspace/lockfile as the initial dependency authority until package extraction requires workspace members.
2. Define supported Python version, dependency groups, reproducible lock/update policy, and CI cache strategy.
3. Separate runtime dependencies from development/test/security-tool extras.
4. Add package metadata only when a package has actual importable code and a stable interface.
5. Keep API, worker, CLI, MCP, and frontend dependencies isolated by application boundary.
6. Add static import-boundary checks and type-checking in CI after the contracts are stable.
7. Define environment configuration, secret injection, health/readiness, shutdown, and local developer commands.
8. Avoid making AI provider SDKs mandatory for API startup or non-AI features.

## Phase 2 review conclusion

The architecture baseline matches the current modular FastAPI foundation and the repository's intended local/cloud, REST/MCP/CLI, BYOAI direction. The principal implementation gap is that execution workers and the MCP/CLI transports are not yet wired as runtime applications. Phase 3 should establish reproducible environments and dependency boundaries before those processes are implemented.
