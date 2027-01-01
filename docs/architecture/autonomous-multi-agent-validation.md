# Autonomous multi-agent production validation status

## Dynamic specialist discovery

`POST /api/v1/agent-hub/workflows/discover-assessment-agents` queries only the
authenticated owner's registered Agent Hub connections. Offline and revoked agents
are excluded. A role is eligible only when the connected peer's heartbeat-advertised
capability set contains every required capability. Selection is deterministic and
does not reuse one connection to impersonate multiple independent specialists.

The response is a proposal only. It does not dispatch work. The owner must review
the mapping and explicitly approve each selected role before calling
`POST /api/v1/agent-hub/workflows/execute-assessment`.

## Connected-agent execution and provider failures

The CLI/MCP/bridge connection remains agent-initiated. The database integration
test covers registration, token-authenticated heartbeat, capability-bound task
enqueue, lease claim, task completion and persisted output. Provider adapter unit
tests cover Claude Code, Codex, Gemini CLI and custom bridge invocation contracts.
Provider health tests cover unconfigured credentials, healthy responses and
rate-limited/degraded responses. Provider credentials remain on the user's runtime;
Z-yron stores only connection-token hashes and bounded execution metadata.

## Workflow crash recovery

Workflow checkpoints use owner-bound PostgreSQL rows, monotonically increasing
versions and compare-and-swap updates. Progress checkpoints renew a 60-second lease.
Recovery claims use `FOR UPDATE SKIP LOCKED`, owner filtering and an expiring lease
so concurrent recovery workers cannot claim the same checkpoint. The database
integration test simulates a worker crash by expiring a lease, proves a second
worker cannot claim a live lease, and proves a later worker can reclaim the expired
checkpoint.

This verifies durable checkpoint and lease reclamation. It does not by itself prove
automatic replay of every external provider invocation: provider-side idempotency
and a continuously deployed recovery worker remain operational requirements.
External side effects must not be blindly replayed after an ambiguous crash.

## Isolated staging validation

`POST /api/v1/agent-hub/staging/validate-control` accepts an immutable scope
snapshot, exact origin and a permitted test category. It re-loads the live
owner-bound authorization snapshot and verifies that the origin and category are
in scope. The staging client additionally requires the exact HTTPS origin in
`ZYRON_STAGING_ALLOWED_ORIGINS`.

The client sends one fixed GET to
`/.well-known/zyron-staging-validation`, with a nonce and authorization reference.
It refuses redirects, non-200 responses, oversized or malformed output, nonce
mismatches and unsupported check IDs. No exploit payloads or state-changing
requests are sent. The staging application must implement the proof contract and
only return `safe_control_verified` after its own isolated safe fixture passes.

## What still requires external provisioning

- At least three distinct live Agent Hub connections with suitable capabilities
  are required for the default recon, evidence-validator and reporting roles.
- Provider integration cannot be certified without real user-managed CLI/MCP
  runtimes and credentials configured outside Z-yron.
- A dedicated staging application must be deployed, its proof endpoint implemented,
  and its exact HTTPS origin added to the environment allowlist.
- The PostgreSQL integration suite must pass in CI. A successful unit test is not a
  substitute for a real connected provider or staging deployment.
