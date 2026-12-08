# Persistent user accounts

## Included

- PostgreSQL `users` table with normalized unique email.
- Argon2 password hashes; plaintext passwords are never stored.
- Server-side role assignment (`owner`, `admin`, `analyst`, `viewer`).
- Account active state, verification timestamp, lock fields and last-login timestamp.
- Database-backed `POST /api/v1/auth/login` endpoint issuing a 15-minute JWT and 30-day opaque refresh token.
- `POST /api/v1/auth/refresh` rotates refresh tokens once; replay of a consumed token revokes its token family.
- `POST /api/v1/auth/logout` revokes the supplied refresh-token family. Existing access JWTs remain valid until their short expiry.\n- Redis-backed per-client-IP limits protect authentication routes (10 login attempts/minute; 30 refresh/logout requests/minute). Limits are shared across API workers; auth fails closed if Redis is unavailable.\n- Login success/failure, refresh success/failure and logout are written to the PostgreSQL `audit_events` table without recording passwords or raw tokens.
- Five consecutive incorrect passwords trigger a 15-minute account lock; successful login clears the counter.

## Apply migration

Run migrations in order:

```powershell
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/001_initial_schema.sql
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/002_users.sql
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f infra/postgres/003_refresh_tokens.sql\n\n# Configure REDIS_URL to the TLS Redis/Valkey connection string before starting the API.
```

## Account provisioning

There is deliberately no public registration endpoint. A trusted operator must provision
the first owner account through a controlled administrative script or database operation.
Do not assign owner/admin roles based on user-supplied registration data.

## Before public deployment

Add email verification, invitation flow, IP/device-level login rate limiting, password reset,
MFA, auth audit events, and a bounded async PostgreSQL connection pool. Store refresh tokens
securely on clients; never log or expose them. Access JWTs are not immediately revoked by logout. Account lockout alone is not sufficient protection against credential stuffing or
denial-of-service. The login route is not ready for unrestricted public exposure until these
controls are enabled.
