# Z-yron CLI Agent Bridge

The bridge connects a user-managed local agent CLI to the Z-yron Universal Agent Hub. It polls only tasks explicitly dispatched to the registered connection and returns bounded output.

## Install and run

From the repository root:

    python -m pip install httpx
    PYTHONPATH=apps/cli python -m zyron_cli --api-url https://your-zyron-api.example --token "$ZYRON_AGENT_TOKEN" --command claude --arg=-p

For Codex or Gemini, use --command codex or --command gemini. Supply fixed CLI arguments with repeated --arg options where the installed CLI supports non-interactive mode. Confirm the exact flags and output behavior for your installed CLI version.

The bridge never invokes a shell. It uses an explicit executable resolved from PATH, passes the task prompt on stdin, enforces a timeout, caps stdout and stderr, and reports safe error codes. Keep the agent token private; revoke the connection immediately if it is exposed.

This is a local execution bridge: the user's machine runs their own CLI and retains their provider credentials. Z-yron does not receive or store provider API keys. Run the bridge under a dedicated OS account with least privilege and access only to the user's authorized project workspace.


## External MCP servers

Discover an explicitly configured MCP Streamable HTTP server without registering
it with Agent Hub:

    zyron-agent-bridge --mcp-url https://mcp.example.com/mcp --mcp-token "$MCP_TOKEN" --mcp-discover-only

To register the server as a durable generic-MCP agent, also provide its Z-yron
agent connection token:

    zyron-agent-bridge --api-url https://your-zyron-api.example --token "$ZYRON_AGENT_TOKEN" --mcp-url https://mcp.example.com/mcp --mcp-token "$MCP_TOKEN"

MCP tool arguments are validated against the server-advertised JSON Schema.
Tools marked destructive or non-read-only are denied unless the operator explicitly
passes --allow-destructive-mcp. This client-side guard does not replace Z-yron
scope snapshots, server RBAC, tool-side authorization, or operator approval.
