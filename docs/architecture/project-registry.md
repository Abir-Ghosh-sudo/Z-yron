# Project Registry and Authorization Boundary

The Project Registry is the onboarding boundary for developer-owned assets.

## Supported project records

- local: a local source-code project; registration stores metadata only.
- github: a GitHub repository URL; registration does not clone or access the repository.
- web: a web application with normalized HTTP(S) origin targets.
- api: an API project with normalized HTTP(S) origin targets.

## API

- POST /api/v1/projects: register project metadata for the authenticated developer.
- GET /api/v1/projects: list only the caller's projects.
- GET /api/v1/projects/{project_id}: read only a caller-owned project; other owners receive 404.
- POST /api/v1/projects/{project_id}/authorization/attest: record an explicit authorization declaration.

All routes require existing project RBAC permissions. Owner identity is taken from the validated access token, never from request input. Project rows are queried by both project ID and authenticated owner ID.

## Important trust boundary

authorization_status=attested means a signed-in user explicitly declared that they have authority to test the project until the stated expiry. It is NOT independent proof of GitHub, DNS, hosting-account, or infrastructure ownership. The API does not fetch URLs, resolve DNS, clone repositories, or run scanners. The operation only records metadata and an audit event.

Before any scanner is enabled, a later phase must add verifiable repository/domain control challenges, bind immutable project scopes to project IDs, re-check authorization expiry at execution time, and enforce scope in isolated workers. No scan is started by this registry.

## Migration

Apply infra/postgres/005_projects.sql after the existing migrations.
