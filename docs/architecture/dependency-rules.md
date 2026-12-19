# Dependency rules

## Allowed direction
- REST, MCP and CLI adapters call application services.
- Application services coordinate domain rules and ports.
- Domain policy/value objects do not import FastAPI, Redis, PostgreSQL drivers, provider SDKs or scanner implementations.
- Infrastructure adapters implement inward-facing ports.
- Workers use the same policy and persistence contracts as the API.
- Tool adapters receive narrow execution context, never user-session internals.

## Forbidden dependencies
1. Domain code importing transport frameworks.
2. Scope policy importing agent/model packages.
3. Agent output writing persistence directly.
4. Tool adapters making authorization decisions.
5. API routes constructing SQL or launching scanner processes.
6. Persistence adapters importing route handlers.
7. Model gateway being required for deterministic policy or lifecycle transitions.

Use typed contracts and explicit ports. Avoid shared utility packages becoming hidden dependency hubs. Add automated import-boundary checks as modules mature; until then enforce these rules in review.
