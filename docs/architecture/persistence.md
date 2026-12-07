# PostgreSQL persistence foundation

The first migration creates authorization records, immutable scope snapshots, scan lifecycle
records, audit events, and findings. It intentionally does not store API keys, passwords,
session tokens, or other provider secrets.

## Apply migration

Ensure `DATABASE_URL` is set in the local environment, then run:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f infra/postgres/001_initial_schema.sql
```

For PowerShell:

```powershell
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/001_initial_schema.sql
```

The database role needs permission to create tables and indexes for the initial migration.
Use a separate least-privilege runtime role for the application in production.

## Scope snapshot repository

`zyron_api.persistence.postgres.save_scope_snapshot` persists a snapshot and is idempotent
for an identical snapshot ID. `get_scope_snapshot` reloads and validates the stored JSON
through the Pydantic schema.

The repository currently opens a connection per operation. Before production deployment,
replace this with a bounded async connection pool, add migration version tracking, and
wire graceful shutdown. Do not enable scan execution until authorization, DNS/IP egress
validation, user authentication, and worker-side scope checks are integrated.
