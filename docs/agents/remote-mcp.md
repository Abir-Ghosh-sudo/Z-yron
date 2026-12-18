# Remote Z-yron MCP (Streamable HTTP)

Z-yron supports a remote **Streamable HTTP** MCP endpoint in addition to the local STDIO process. This first remote deployment is intentionally single-connection: run one isolated process/service per registered Agent Hub connection token.

## Security model

- Every HTTP request must include `Authorization: Bearer <agent-connection-token>`.
- The token is checked in constant time at the HTTP boundary and then revalidated against the Agent Hub database by the MCP tools.
- Revoked or unknown tokens fail closed.
- The service uses stateless Streamable HTTP and JSON responses, with a 1 MiB request-body limit.
- DNS-rebinding protection is explicitly configured through the allowed Host and Origin lists.
- Use HTTPS at the public reverse proxy/load balancer. Never expose this service over plain public HTTP.
- Do not put the token in a URL, query string, browser bundle, source file, shared config, or logs.

This is **not yet multi-tenant**: one process is bound to one registered connection token. Do not share one process/token across unrelated users. OAuth 2.1 authorization-server discovery and per-request multi-tenant identity routing are follow-up work.

## Prerequisites

1. Apply database migrations `001` through `004`.
2. Register one Agent Hub connection and securely retain its one-time token.
3. Install dependencies from the repository root:

   ```bash
   uv sync
   ```

4. Configure the environment:

   ```bash
   export ZYRON_AGENT_TOKEN="zyr_agent_..."
   export ZYRON_MCP_ALLOWED_HOSTS="mcp.example.com,mcp.example.com:*"
   export ZYRON_MCP_ALLOWED_ORIGINS="https://your-approved-client.example"
   export ZYRON_MCP_BIND_HOST="0.0.0.0"
   export ZYRON_MCP_PORT="8001"
   ```

   Use only the exact hostname(s) served by your deployment. If no browser-based MCP client is used, the origin list may be empty. The TLS proxy should preserve the public Host header.

5. Start the service:

   ```bash
   PYTHONPATH=apps/api uv run python -m zyron_api.agents.http_server
   ```

The MCP endpoint is `https://mcp.example.com/mcp` after TLS termination at your reverse proxy.

## Client configuration

Configure an MCP client to use the Streamable HTTP URL and send the registered connection token as a bearer credential. For example, a compatible client configuration has the shape:

```json
{
  "mcpServers": {
    "zyron": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <agent-connection-token>"
      }
    }
  }
}
```

Exact configuration keys vary by host and version. Keep this configuration local and untracked. Do not commit a real token.

## Operational notes

- Run one isolated deployment per agent connection. Rotate by registering a new connection, deploying with the new token, validating it, and revoking the old connection.
- A process restart is required after token rotation because the process is intentionally bound to its startup token.
- Restrict inbound traffic at the reverse proxy/firewall to the intended clients; rate-limit requests and enforce TLS there.
- The current MCP tool set is limited to specialist catalogue and owner-scoped assessment record operations. It does not execute scanners or authorize targets.
- This service does not implement an OAuth authorization server or automatic OAuth login. The bearer token is provisioned out-of-band from the Agent Hub.

## Local STDIO remains available

For local MCP hosts, continue using:

```bash
PYTHONPATH=apps/api ZYRON_AGENT_TOKEN="zyr_agent_..." \
  uv run python -m zyron_api.agents.mcp_server
```
