# Native BYO Agent Integrations

Z-yron connects to agents that the user has installed and authenticated. Provider
credentials stay on the user's machine; Z-yron stores only its own one-time agent
connection token hash and task/session metadata.

## Supported local CLI profiles

Run the bridge from the CLI package environment:

```bash
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --provider claude-code
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --provider codex
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --provider gemini-cli
```

Profiles use fixed argv vectors and never invoke a shell:
- Claude Code: `claude -p --output-format json`
- Codex: `codex exec --json -`
- Gemini CLI: `gemini -p --output-format json`

The bridge probes installed native CLI versions during the authenticated handshake,
normalizes provider-specific JSON/JSONL results, extracts provider session identifiers
when present, and captures usage counters only when the provider returns them.

### Grok

There is no assumed first-party Grok local CLI contract. Connect a user-managed
Grok-compatible CLI or bridge explicitly:

```bash
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --provider grok --command /absolute/path/to/your-grok-bridge --arg --json
```

The Grok profile advertises reasoning and structured-output only. It does not
claim code execution, tool calling, or a native xAI CLI. The executable and
authentication are managed by the user.

For any custom executable:

```bash
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --provider generic --command /absolute/path/to/agent --arg --json
```

## Least-privilege local execution

The bridge requires a fail-closed Linux bubblewrap profile by default. Only pass
`--allow-unsandboxed` when an operator explicitly accepts the reduced isolation. The sandbox:
- starts a new PID, IPC and UTS namespace;
- mounts system binaries and libraries read-only;
- mounts only selected provider credential files read-only while keeping its temporary config/cache directory ephemeral;
- uses a private temporary filesystem as the working directory;
- does not mount the user's project tree or Docker socket;
- keeps outbound networking available for the user's provider connection.

The sandbox is not a substitute for a dedicated VM. Provider CLI builds installed
outside `/usr` or `/bin` are rejected by this profile. If bubblewrap is unavailable,
the bridge refuses to start when sandbox mode is required. Unsandboxed execution
must be an explicit local operator decision.

## Generic external MCP servers

Run the bridge in MCP mode to attach a user-selected server to the durable Agent
Hub queue:

```bash
zyron-agent-bridge --api-url https://YOUR-ZYRON-API --token "$ZYRON_AGENT_TOKEN" --mcp-url https://MCP-SERVER/mcp
```

Set `ZYRON_EXTERNAL_MCP_TOKEN` if the external MCP server requires bearer
authentication. Tasks for this connection must use a JSON objective with exactly
`tool_name` and `arguments` fields. The bridge performs initialize/tools-list,
reports discovered capabilities through the authenticated heartbeat, checks the
task's required capability before calling a tool, and persists bounded result
metadata.

The `zyron_cli.mcp_client.MCPHTTPClient` class is also available for direct use. The client negotiates protocol version 2025-03-26,
performs `tools/list`, and exposes bounded `tools/call`. Remote endpoints require
HTTPS; redirects, URL credentials, fragments and private/special-purpose IP
literals are rejected. Credentials are supplied in-memory and are never logged.

Capability discovery is descriptive only. Advertised MCP tools are mapped to
conservative capability labels; they do not grant server permissions. The API
re-checks the owner's RBAC permissions and the registered connection's declared
capabilities before queuing work.

## Sessions, retries and observability

Each durable task has a stable UUID session identifier, plus an optional native
provider session identifier. Expired worker leases are reclaimed by the durable
queue up to the configured attempt limit. A provider-native resume is used only
when the provider returned a session identifier and its adapter supports resume;
otherwise a retry starts a fresh provider invocation under the same Z-yron task
session.

Execution metadata stores provider name, duration, output size, session ID and
usage counters only when available. Credentials, prompts, raw environment
variables and authorization secrets must not be written to observability fields.

## Important limits

- Claude Code, Codex and Gemini CLI adapters depend on compatible local CLI
  versions installed by the user; integration tests validate argv contracts and
  parsers, not every vendor release.
- Grok uses a configured user bridge/CLI, not an invented official CLI.
- The generic MCP bridge currently targets Streamable HTTP; stdio MCP servers
  need a separately supervised local transport.
- Capability discovery is not a security audit of remote tool behavior. The
  server's RBAC, scope snapshot, explicit approval and tool permission policy
  remain authoritative.
