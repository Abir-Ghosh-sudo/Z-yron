# Connect AI clients to the Z-yron MCP server

Z-yron currently exposes a **local MCP server over STDIO**. This guide configures an MCP-capable host to launch it as a child process.

## Prerequisites

1. Use a supported Python version (3.11+).
2. Clone the Z-yron repository and install dependencies from the repository root:

   ```bash
   uv sync
   ```

3. Apply database migrations `001` through `004` and configure the API/database environment as documented in the deployment guide.
4. Register an Agent Hub connection while signed in to Z-yron. Copy the one-time connection token when it is shown. Store it in your local secret manager; do not commit it or paste it into source control.

The MCP process reads `ZYRON_AGENT_TOKEN` from its environment. It validates the token against the Agent Hub database for every tool call. Revoking the connection disables subsequent tool calls.

## Generic STDIO configuration

The server command, when launched from the repository root, is:

```bash
PYTHONPATH=apps/api ZYRON_AGENT_TOKEN="<your-one-time-token>" uv run python -m zyron_api.agents.mcp_server
```

An MCP host configuration should launch the equivalent command with:

- command: `uv`
- arguments: `run`, `--directory`, `<absolute-path-to-Z-yron-repository>`, `python`, `-m`, `zyron_api.agents.mcp_server`
- environment: `PYTHONPATH=apps/api` and `ZYRON_AGENT_TOKEN` set locally

Use an absolute repository path. Keep the token in the host's local, untracked configuration or secret store.

## Example: Claude Code

From the repository root, register the server for the current project:

```bash
claude mcp add --transport stdio zyron \
  --env PYTHONPATH=apps/api \
  --env ZYRON_AGENT_TOKEN="$ZYRON_AGENT_TOKEN" \
  -- uv run python -m zyron_api.agents.mcp_server
```

The environment variable must already be set in the shell running the command. Review the registered server with `claude mcp get zyron`.

## Example: Codex CLI

Add a local server entry to the user's Codex configuration (`~/.codex/config.toml`), adapting the repository path:

```toml
[mcp_servers.zyron]
command = "uv"
args = ["run", "--directory", "/absolute/path/to/Z-yron", "python", "-m", "zyron_api.agents.mcp_server"]
env = { "PYTHONPATH" = "apps/api", "ZYRON_AGENT_TOKEN" = "replace-with-locally-managed-token" }
startup_timeout_sec = 20
tool_timeout_sec = 60
```

Prefer a locally injected environment variable or secret manager over storing the literal token in a shared config file. If your Codex version supports environment interpolation, use that facility.

## Example: Gemini CLI

Add an entry to the Gemini CLI MCP settings file (`.gemini/settings.json` in the project or the user's global settings), adapting the repository path:

```json
{
  "mcpServers": {
    "zyron": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/absolute/path/to/Z-yron",
        "python",
        "-m",
        "zyron_api.agents.mcp_server"
      ],
      "env": {
        "PYTHONPATH": "apps/api",
        "ZYRON_AGENT_TOKEN": "inject-your-local-token"
      },
      "timeout": 20000
    }
  }
}
```

Do not commit a settings file containing a real connection token.

## Available MCP tools

- `list_security_specialists`
- `get_my_connection_status`
- `list_my_assessments`
- `get_my_assessment`
- `cancel_my_queued_assessment`

Assessment tools currently read or cancel existing queued assessment records. They do **not** execute scanners or claim that a scan has run.

## Current limitations

- STDIO is the implemented transport. Remote Streamable HTTP and OAuth authorization are not implemented yet.
- Host configuration examples are setup guidance, not proof of end-to-end compatibility across every client version. Validate with the installed client version.
- The current server exposes a deliberately narrow tool set. It does not provide arbitrary shell execution, unrestricted URL fetching, or target-testing capabilities.
- A connected model/agent inherits only the authenticated account's permitted data access. It does not gain authorization to expand assessment scope.

## Troubleshooting

- **Missing token:** confirm `ZYRON_AGENT_TOKEN` is present in the MCP process environment.
- **Database unavailable:** verify the database URL and that migrations `001`–`004` have been applied.
- **Invalid or revoked token:** create a new Agent Hub connection; the original token is shown only once.
- **Module not found:** launch from the repository root and set `PYTHONPATH=apps/api`.
