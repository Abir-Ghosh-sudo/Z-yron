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

## Live MCP server (stdio)

Z-yron now includes an actual MCP server using the official MCP Python SDK. The local
transport is **stdio**, intended for a local MCP host that launches a Z-yron process
with one registered Agent Hub token. Remote clients use the shared OAuth-protected
Streamable HTTP resource server.

1. Apply migrations through `infra/postgres/004_agent_hub.sql`.
2. Register an agent with `POST /api/v1/agent-hub/connections` using a user access token.
3. Copy the returned `connection_token` immediately; it is shown only once.
4. In the MCP host's server environment, set `ZYRON_AGENT_TOKEN` to that token.
5. Launch from the repository root:

```bash
uv sync --extra dev
ZYRON_AGENT_TOKEN="zyr_agent_..." uv run python -m zyron_api.agents.mcp_server
```

The host must start the process with the repository root and `apps/api` import path
available. The recommended development invocation is:

```bash
PYTHONPATH=apps/api ZYRON_AGENT_TOKEN="zyr_agent_..." \\
  uv run python -m zyron_api.agents.mcp_server
```

### Exposed MCP tools

- `list_security_specialists` — read the specialist-agent catalogue.
- `get_my_connection_status` — inspect this agent's connection only.
- `list_my_assessments` — list assessment records belonging to the connection owner.
- `get_my_assessment` — read one assessment belonging to the owner.
- `cancel_my_queued_assessment` — cancel only an owned assessment that is still queued.

Every STDIO tool call revalidates the connection token against PostgreSQL. Remote
OAuth requests validate the JWT and resolve its `sub`, `zyron_connection_id`, and
`zyron_agent_id` claims to the exact active connection. Revoked, missing, or ambiguous identities fail
closed. Assessment records are queue metadata: listing or reading them does not
imply a worker has run.

The server intentionally exposes no arbitrary shell, URL fetch, scanner execution,
scope expansion, or target-testing tool. Those capabilities must be added only after
the execution worker, immutable scope enforcement, and approval gates are implemented.

### Current transport boundary

- Implemented: local MCP over STDIO and remote Streamable HTTP as an OAuth 2.1
  resource server with RFC 9728 Protected Resource Metadata.
- OAuth token issuance, login, and consent are delegated to the configured external
  identity provider; Z-yron does not run an authorization server.
- Vendor-specific Claude Code/Codex/Gemini configuration validation and coordinated
  multi-agent task delegation remain future work.
- The CLI and bridge descriptors remain contracts, not automatic integrations.

See [Remote MCP deployment](remote-mcp.md) for issuer/JWKS configuration, token
claims, required scopes, multi-tenant identity mapping, and deployment security.
