# PostgreSQL operations

## Migration lifecycle

SQL migrations live in `infra/postgres/` and are applied in ascending numeric order. The runner records each filename and SHA-256 checksum in `schema_migrations`, uses a PostgreSQL transaction-scoped advisory lock to serialize deploys, and rejects edits to already-applied migration files.

```bash
# Apply pending migrations from a local Python environment
make db-migrate

# Check applied checksums and show pending migrations
make db-migrate-check
```

Docker Compose runs the migration service after PostgreSQL passes its health check and before the API starts. A failed migration prevents the API container from starting.

**Never edit an applied migration.** Add a new forward-only numbered migration instead. Take a database backup before production schema changes and rehearse restore procedures.

## Backup and restore

```bash
# Backup (run where pg_dump can reach the database)
pg_dump --format=custom --no-owner --file=zyron-$(date +%F).dump "$DATABASE_URL"

# Restore into a deliberately selected target database
pg_restore --clean --if-exists --no-owner --dbname="$RESTORE_DATABASE_URL" zyron-backup.dump
```

Store backups encrypted, restrict access, and test restores regularly. Do not place database dumps, passwords, API keys, or private customer data in Git.

## Readiness

- `GET /health` is a liveness check and does not depend on PostgreSQL.
- `GET /ready` returns HTTP 200 only when PostgreSQL accepts a bounded query.
- A successful readiness check confirms connectivity, not that every external integration or future worker is operational.


## Ownership migration and account provisioning

Migration `006_scope_ownership.sql` adds a non-null owner key to immutable scope
snapshots. Existing rows are associated with an account only when the stored
`authorized_by` value matches a user ID or normalized account email. Unmatched
legacy records are assigned the reserved `legacy-unassigned` owner and are not
visible through authenticated owner-scoped scope retrieval. Review and reconcile
those records through a controlled operator process before any manual reassignment.

Projects, scans and scope snapshots are queried with the authenticated principal's
owner/requester ID. An opaque resource identifier is not an authorization check.

Z-yron intentionally does not expose public self-registration in this phase.
Account creation is an operator-controlled operation through the persistence
provisioning interface; do not expose `create_user` as an unauthenticated route.
The login and refresh endpoints require Redis-backed rate limiting, and refresh
tokens are stored only as SHA-256 hashes.
