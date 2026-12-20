# Worker lifecycle event contract

Worker-owned terminal transitions are persisted as one PostgreSQL transaction. The scan
state update, audit event, and transactional outbox event either all commit or all roll
back.

## Events

- `scan.completed`: emitted only when the current, unexpired lease owner completes a scan.
- `scan.retry_scheduled`: emitted when a failed attempt is returned to the queue.
- `scan.failed`: emitted when the attempt budget is exhausted.

The outbox payload contains stable scan identity, requester identity, final state, and a
sanitized error code where applicable. Raw exception messages and request data are not
copied into event payloads. Delivery remains at-least-once; downstream consumers must
deduplicate by the outbox `event_id`.

A stale worker whose lease has expired cannot update the scan or create a terminal event.
