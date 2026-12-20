# Transactional event delivery

Scan creation and queued-scan cancellation write their domain row and outbox event on
the same PostgreSQL connection/transaction. A failed event insert therefore rolls back
the corresponding state change instead of silently losing the event.

The dispatcher claims rows with `FOR UPDATE SKIP LOCKED` and a time-bounded lease,
then appends them to the Redis Stream `zyron:events`. Successful delivery is marked
published only while the dispatcher still owns the row. Failures use bounded exponential
backoff and are dead-lettered after ten attempts.

Delivery is **at least once**, not exactly once: a process can crash after Redis accepts
an event but before PostgreSQL records `published_at`. Every event carries a stable
`event_id`; consumers must deduplicate by that ID. Redis Streams should be configured
with persistence appropriate to the deployment. The stream is trimmed approximately at
100,000 entries; downstream consumers must monitor lag and retention.

Finding status updates and their audit records now share one PostgreSQL transaction.
A failure to write the audit event rolls back the triage update.
