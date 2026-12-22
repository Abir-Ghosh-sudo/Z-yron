# Operator account provisioning

Z-yron intentionally has no public self-registration endpoint in the foundation
release. This avoids exposing account creation and privileged role assignment before
invitation, email verification, recovery and abuse controls are implemented.

After PostgreSQL migrations have been applied, an operator with shell access to the
deployment environment can create an account:

```bash
uv run --env-file .env python -m zyron_api.persistence.provision_user \
  --email admin@example.com \
  --display-name "Z-yron Admin" \
  --role owner
```

The password is prompted interactively twice. It is never accepted as a CLI argument,
printed, or persisted in plaintext. Roles are restricted to `owner`, `admin`,
`analyst`, and `viewer`; grant elevated roles only through a trusted operator.

Disable an account directly through the controlled database administration process
by setting `users.is_active = FALSE`. API authorization reloads account status and
role from PostgreSQL for every authenticated request, so deactivation and role
changes take effect immediately for subsequent requests.

Do not expose PostgreSQL to the public internet. Use a secret manager for deployment
credentials and rotate the JWT signing secret through a planned session invalidation.
