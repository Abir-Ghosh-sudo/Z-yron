# Storage

**Boundary:** persistence ports and infrastructure adapters.

Owns repository interfaces and adapters for PostgreSQL, object/evidence storage, and ephemeral queue/lock integrations. PostgreSQL remains authoritative for identity, project, authorization, scope, scan, audit, and finding records. Redis/Valkey is not the source of truth for authorization or ownership.

Domain/application code depends on repository ports, not database drivers. Migrations are ordered, reviewed, forward-only, and tested on clean install and upgrade paths.