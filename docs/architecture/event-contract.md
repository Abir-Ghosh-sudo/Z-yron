# Internal event envelope

Events communicate committed domain transitions. PostgreSQL remains authoritative; events are not an alternate source of truth.

Each versioned envelope contains event_id, event_type, schema_version, occurred_at, producer, aggregate_type, aggregate_id, aggregate_version, correlation_id, optional causation_id and a typed minimized payload.

Publish only after the state transition commits. Consumers deduplicate by event_id and tolerate redelivery/out-of-order delivery. Breaking payload changes increment schema version. Events contain references and digests, never secrets, bearer tokens, raw environment dumps or unrestricted file content.

Initial vocabulary: project.registered.v1, authorization.attested.v1, scope.snapshot.created.v1, scan.requested.v1, scan.queued.v1, scan.attempt.started.v1, tool.execution.finished.v1, evidence.validated.v1 and finding.created.v1.

Use a transactional outbox or equivalent durable handoff where delivery is required for correctness. This contract does not claim an outbox dispatcher is present.
