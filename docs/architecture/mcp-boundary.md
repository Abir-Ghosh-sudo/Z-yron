# MCP integration boundary

MCP is the preferred external agent/tool integration surface. It adapts Z-yron application services; it is not a privileged bypass.

Each MCP tool has a narrow purpose, typed schema, explicit risk class and documented side effects. Separate read-only tools from state-changing or execution-triggering tools.

Every invocation is bound to an authenticated principal and checked by the same RBAC, ownership, authorization, scope and approval rules as REST. MCP client identity does not grant access to every tenant.

MCP tools submit requests to application services. They do not launch scanner binaries, write database rows directly or execute arbitrary shell commands in the MCP server process.

Audit tool identity/version, principal, correlation ID, policy decision and result status. Redact secrets. Long-running work returns a durable scan/job reference. Version tool schemas explicitly; REST and MCP share domain behavior.
