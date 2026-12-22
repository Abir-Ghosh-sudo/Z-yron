# Universal Agent Hub

The Hub supports actual connected agent execution rather than treating registry records as executors.

- Authenticated REST connection registry and revocation.
- Durable PostgreSQL task queue with row locking, skip-locked claims and expiring leases.
- MCP Streamable HTTP JSON-RPC endpoint at /mcp with initialize, notifications/initialized, tools/list, tools/call and ping.
- MCP tools: agent_hub_list_connections, agent_hub_dispatch_task, agent_hub_execute_workflow, agent_hub_get_task.
- Agent-side CLI bridge under apps/cli/zyron_cli, polling tasks and executing an explicitly configured local executable without shell invocation.
- Task dispatch is owner-bound and requires a persisted scope snapshot owned by that principal. Capability requirements are checked against the registered connection.
- Task completion is accepted only from the same non-revoked connection while its lease is valid. Output is finite JSON and capped at 1 MiB.
- Multi-agent DAG execution is exposed at POST /api/v1/agent-hub/workflows/execute. Independent tasks are dispatched concurrently to their selected agent connections; dependent tasks receive successful upstream outputs through the orchestration engine. Retry and dependency-blocking behavior comes from the existing bounded orchestration engine.

## MCP client configuration

Configure an MCP client to send authenticated Streamable HTTP requests to https://<your-api>/mcp with the user's Z-yron bearer access token. The API uses the same principal and RBAC rules as REST. MCP does not grant tool access merely because a client can speak MCP.

## CLI bridge

Register a connection through POST /api/v1/agent-hub/connections using protocol=cli, then save the one-time connection_token. Run the bridge using PYTHONPATH=apps/cli python -m zyron_cli --token <token> --command <installed-cli>. Dispatch tasks through the authenticated REST endpoint or MCP tool. Revoke the connection to stop future claims.

## Multi-agent workflow request

POST /api/v1/agent-hub/workflows/execute with a scope_snapshot_id and a tasks array. Each task supplies a unique task_id, connection_id, objective, optional depends_on list, required_capabilities, timeout_seconds, max_attempts and explicit approval_confirmed=true. The API validates the DAG, verifies scope ownership, queues work for the registered connection, and waits for the agent-side bridge to return results. Use approval_confirmed=true is required on every task before the workflow engine will dispatch it; false leaves the task blocked.

## Operational limits

Workflow execution currently runs in the API request process while individual agent tasks are persisted in PostgreSQL. If the API process restarts, the task rows remain, but the in-memory DAG coordinator is not crash-resumable; durable workflow checkpoint/recovery is a separate follow-up. CLI behavior varies by vendor and version; the bridge is a generic local process adapter, not a vendor SDK. Run it under a least-privilege OS account.
