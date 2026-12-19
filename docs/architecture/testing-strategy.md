# Architecture verification strategy

## Test layers
1. Domain unit tests: scope normalization, state transitions, policy, risk and ownership invariants.
2. Application tests: service orchestration with fake ports; verify ordering and deny paths.
3. Persistence integration: PostgreSQL migrations, transactions, uniqueness, owner isolation, outbox atomicity and concurrency.
4. Transport tests: REST/MCP/CLI schemas, authentication, error mapping and authorization parity.
5. Worker tests: duplicate delivery, lease expiry, stale-worker fencing, cancellation and retries.
6. Sandbox tests: filesystem, process, resource and network isolation under adversarial inputs.
7. End-to-end: authorized project → immutable scope → policy gate → queued attempt → isolated tool → validated evidence → report.

## Security properties
Test that agents cannot expand scope, tools cannot bypass policy, cross-tenant identifiers reveal no records, secrets do not leak into logs/events and dependency outages fail closed.

Add import-boundary tests as modules mature. Verify domain packages do not import transport/infrastructure frameworks and REST/MCP adapters call shared services.

CI unit tests alone do not prove production sandboxing or end-to-end scan execution. Sandbox tests use isolated fixtures and never target public systems.
