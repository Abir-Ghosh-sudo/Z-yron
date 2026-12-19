# Data ownership and persistence

PostgreSQL is authoritative for users, project ownership, authorization declarations, scope snapshots, scan state, audit events, tool execution metadata, evidence and findings. Redis holds ephemeral queue/cache/coordination data only.

Every user-owned project and scope snapshot has an owner identity. Reads and mutations constrain resource ID and authenticated owner ID. Owner identity comes from validated credentials, never caller-controlled request fields. Scan requester, project owner and approving operator are distinct.

Legacy records without resolvable ownership remain quarantined and are not exposed to ordinary users. Business state transitions and required audit records commit atomically. Required event publication uses a transactional outbox or equivalent durable handoff.

Passwords are adaptive hashes; refresh tokens are stored as hashes or non-replayable references. Provider credentials and signing secrets do not belong in project, scan, evidence or report rows. Retention is explicit per data class; temporary artifacts have bounded retention.
