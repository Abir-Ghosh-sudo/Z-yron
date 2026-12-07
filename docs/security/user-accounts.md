# Persistent user accounts

## Included

- PostgreSQL `users` table with normalized unique email.
- Argon2 password hashes; plaintext passwords are never stored.
- Server-side role assignment (`owner`, `admin`, `analyst`, `viewer`).
- Account active state, verification timestamp, lock fields and last-login timestamp.
- Database-backed `POST /api/v1/auth/login` endpoint issuing a 15-minute JWT.

## Apply migration

Run migrations in order:

```powershell
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/001_initial_schema.sql
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/002_users.sql
```

## Account provisioning

There is deliberately no public registration endpoint. A trusted operator must provision
the first owner account through a controlled administrative script or database operation.
Do not assign owner/admin roles based on user-supplied registration data.

## Before public deployment

Add email verification, invitation flow, login rate limiting, failed-attempt tracking and
temporary lockout, password reset, MFA, refresh-token rotation/revocation, audit events,
and a bounded async PostgreSQL connection pool. The login route is not ready for unrestricted
public exposure until those controls are enabled.
