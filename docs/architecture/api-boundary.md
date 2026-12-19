# API boundary and transport contracts

REST is the versioned internal application API and transport for the optional dashboard. Routes remain thin: authenticate, validate transport input, call an application service and map a typed result to HTTP.

Application routes live under /api/v1. Prefer additive optional response fields. Breaking changes require a new version or deprecation window. Health/readiness endpoints must not expose secrets or infrastructure details.

Errors use a stable envelope: machine-readable code, safe message, optional field details and correlation ID. Never return stack traces, SQL text, tokens, provider credentials or internal filesystem paths.

Use standard HTTP semantics: 400 malformed input, 401 missing/invalid identity, 403 forbidden, 404 for intentional ownership hiding, 409 state conflict, 422 validation failure, 429 rate limit and 5xx service failure.

State-changing operations define idempotency before retries. MCP and CLI call application services, never route functions. All transports share authentication, ownership, policy and audit requirements.
