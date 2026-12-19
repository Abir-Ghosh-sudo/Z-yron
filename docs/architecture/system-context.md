# System context

Z-yron coordinates authorized security assessment: project registration, explicit authorization, immutable scope, deterministic policy, isolated tool execution, evidence validation and reporting.

## Actors
- Developer/project owner registers assets, declares authorization and reviews results.
- Operator approves sensitive actions and reviews evidence.
- Administrator manages identities, deployment and policy.
- Agent proposes plans and interprets evidence; it cannot authorize or expand scope.
- Tool adapter invokes one registered capability under an approved execution context.

## System boundary
The control plane owns identity, ownership, authorization, scope snapshots, scan state, policy decisions and audit records. The execution plane runs approved tools in isolated workers and returns bounded evidence. PostgreSQL is durable truth; Redis is ephemeral queue/cache coordination only.

## Integrations
MCP is the preferred external agent/tool surface. Versioned REST is the internal application API and supports the optional dashboard. CLI supports setup and automation. Core workflows do not depend on browser state.

## Trust and status
External input, agent plans and tool output are untrusted. Deterministic policy is authoritative. A user attestation is not independent proof of asset ownership. Existing API/auth/project/scope/scan foundations are partial; dedicated workers, enforced sandboxing, durable queue processing and end-to-end execution are not complete.
