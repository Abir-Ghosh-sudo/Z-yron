# Remote Z-yron MCP (OAuth 2.1 Streamable HTTP)

Z-yron's remote MCP endpoint is an OAuth 2.1 **resource server**. It verifies access tokens issued by an external authorization server (for example, Keycloak, Auth0, Microsoft Entra, or another standards-compatible provider). Z-yron does not issue tokens or host a login/consent page.

## Multi-tenant identity model

One shared MCP service can serve many users and agent connections:

1. The OAuth access token's `sub` identifies the Z-yron account (`owner_id`).
2. The token must contain `zyron_agent_id` matching the registered Agent Hub `agent_id`, plus `zyron_connection_id` matching that exact registered connection UUID.
3. The `client_id` or `azp` claim identifies the OAuth client application.
4. Z-yron resolves `(sub, zyron_connection_id, zyron_agent_id)` to one exact active database connection. Missing, revoked, or ambiguous mappings fail closed.
5. Each tool revalidates the database connection and applies its required scope.

Configure the authorization server to issue access tokens with these claims:

- `iss`: exact configured issuer.
- `sub`: Z-yron account ID used as Agent Hub `owner_id`.
- `aud`: configured Z-yron API audience.
- `exp`, `iat`, `jti`: RFC 9068 access-token lifetime and identifier claims.
- JWT header `typ`: `at+jwt` or `application/at+jwt`.
- `client_id` or `azp`: OAuth client identifier.
- `zyron_agent_id`: registered Agent Hub `agent_id`.
- `zyron_connection_id`: exact Agent Hub connection UUID.
- `scope`: space-separated scopes, including `mcp:connect`.

The mapping is deliberately explicit. Do not use email addresses as stable account identifiers. An OAuth identity must not be able to choose another user's owner ID or agent ID through MCP tool arguments.

## OAuth scopes

- `mcp:connect`: required for every MCP request.
- `assessments:read`: list and read the caller's own assessment records.
- `assessments:cancel`: cancel the caller's own queued assessment records.

The identity provider must issue the scopes needed by each client. STDIO remains a local process boundary and continues to use a one-time Agent Hub connection token.

## Configuration

Set these server-side environment variables:

```bash
ZYRON_OAUTH_ISSUER_URL="https://identity.example.com/"
ZYRON_OAUTH_JWKS_URL="https://identity.example.com/.well-known/jwks.json"
ZYRON_OAUTH_AUDIENCE="https://api.example.com/zyron"
ZYRON_OAUTH_ALGORITHMS="RS256"
ZYRON_MCP_RESOURCE_URL="https://mcp.example.com/mcp"
ZYRON_MCP_ALLOWED_HOSTS="mcp.example.com,mcp.example.com:*"
ZYRON_MCP_BIND_HOST="0.0.0.0"
ZYRON_MCP_PORT="8001"
```

Only RS256 and ES256 are accepted. The verifier requires an RFC 9068 JWT access-token type (`at+jwt` or `application/at+jwt`) and the standard `iss`, `sub`, `aud`, `exp`, `iat`, and `jti` claims; ID tokens are rejected. The JWKS URL and issuer must use HTTPS outside local development. The verifier pins the JWKS endpoint, caches its keys for five minutes, refreshes once when a token presents an unknown key ID, and fails closed on signature, issuer, audience, expiry, or claim errors. A JWKS network outage is surfaced as an upstream server error rather than a misleading invalid-token response.

Start the server:

```bash
PYTHONPATH=apps/api uv run python -m zyron_api.agents.http_server
```

The MCP endpoint is `https://mcp.example.com/mcp`. The SDK publishes OAuth Protected Resource Metadata at the matching `/.well-known/oauth-protected-resource/mcp` path. Clients discover the authorization server from that metadata and obtain tokens from it.

## Security boundaries

- Terminate public traffic with HTTPS; never expose plain HTTP.
- Keep the Host allowlist exact. Do not use wildcard hosts.
- Keep the Origin allowlist empty unless a trusted browser client is intentionally supported.
- Never place access tokens in URLs, logs, browser bundles, or committed configuration.
- Tokens are verified on every HTTP request. Tool handlers also resolve the live Agent Hub connection in PostgreSQL on each operation.
- Revoke the Agent Hub connection to block subsequent tool calls even before the OAuth access token expires.
- The resource server does not implement the authorization server, account login, consent UI, or token issuance. Those belong to the configured identity provider.
- The current MCP tool set exposes specialist metadata and owner-scoped assessment record operations; it does not execute scanners or authorize targets.

## Local STDIO

For local MCP hosts, continue using the one-time Agent Hub connection token:

```bash
PYTHONPATH=apps/api ZYRON_AGENT_TOKEN="zyr_agent_..." \
  uv run python -m zyron_api.agents.mcp_server
```
