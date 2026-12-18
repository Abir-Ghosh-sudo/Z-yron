# Universal Agent Hub

The Hub connects user-owned AI agents to Z-yron. Users bring their own agent runtime
and subscription; Z-yron does not require a Z-yron-owned model-provider API key for
the connection registry.

## Connection protocols

- `mcp`: Model Context Protocol connection descriptor. This registry does not claim
  that every vendor CLI is automatically MCP-compatible.
- `cli`: user-managed CLI integration descriptor. The user runs and controls the CLI.
- `bridge`: a custom adapter that implements the documented bridge contract.

All supported connections are agent-initiated. Z-yron does not accept arbitrary
callback URLs, execute agent-provided shell commands, or grant target authorization
through agent registration.

## API

All user-facing management endpoints require a bearer access token:

- `GET /api/v1/agent-hub/adapters` — protocol descriptors.
- `POST /api/v1/agent-hub/connections` — register a connection; returns a token once.
- `GET /api/v1/agent-hub/connections` — list the current user's connections.
- `GET /api/v1/agent-hub/connections/{id}` — inspect an owned connection.
- `DELETE /api/v1/agent-hub/connections/{id}` — revoke an owned connection.

The agent sends `X-Agent-Token` to `POST /api/v1/agent-hub/heartbeat`.
Tokens are high-entropy, stored only as SHA-256 hashes, never returned again, and
cannot be used after revocation. Heartbeats older than 90 seconds are shown as offline.

## Persistence

Apply `infra/postgres/004_agent_hub.sql` after the existing migrations. The migration
stores connection metadata and token hashes only. Do not put provider API keys,
access tokens, passwords, or arbitrary secrets in metadata.

## Safety boundaries

A connected agent is an identity and capability advertisement, not an authority.
Agent registration cannot create or expand an authorized target scope, approve
destructive testing, bypass server-side RBAC, or directly execute tools. Scan
execution remains governed by the immutable scope and execution policies.

The current Hub supplies connection lifecycle and adapter contracts. A live MCP
server transport, vendor-specific CLI bridges, and coordinated multi-agent task
execution are separate integrations and must not be presented as implemented merely
because a protocol descriptor exists.
