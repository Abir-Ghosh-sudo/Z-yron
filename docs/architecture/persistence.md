# PostgreSQL persistence foundation

PostgreSQL is the durable source of truth for identity, ownership, scope snapshots, scan lifecycle, audit records, evidence and findings. Redis is reserved for ephemeral queue/cache/coordination.

## Migrations

The repository uses a versioned migration runner with SHA-256 checksum verification and PostgreSQL advisory locking. Apply/check migrations through the project Makefile targets:

```bash
make db-migrate
make db-migrate-check
```

The runtime database role should be least-privilege. Migration credentials should be separated from ordinary application credentials in production.

## Connection lifecycle

The API opens a bounded asynchronous PostgreSQL connection pool during application lifespan and closes it during shutdown. Readiness checks verify the primary database dependency. Do not create unbounded per-request connection pools.

## Scope snapshots and ownership

Scope snapshot persistence validates stored data through the schema and enforces owner identity. Project and scope reads must be constrained by both resource ID and authenticated owner ID. Unresolvable legacy ownership remains quarantined rather than being exposed to users.

## Transaction rules

Business state changes and required audit events should commit atomically. Required queue/event publication needs a transactional outbox or equivalent durable handoff. Redis messages are references to PostgreSQL records, not the source of truth.

Do not enable scan execution until authorization, DNS/IP egress validation, user authentication, and worker-side scope checks are integrated and independently tested.
