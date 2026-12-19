# Queue and job-delivery contract

Redis is the initial transport, not durable truth. PostgreSQL owns scan state and attempts. A queue message is a notification/reference to durable work.

Assume at-least-once delivery. Workers tolerate duplicates and must not create duplicate findings or concurrently execute the same attempt. Use durable attempt IDs, atomic claims, leases and idempotent result persistence.

A worker claims an attempt with a lease and heartbeat. Expired leases may be recovered under policy. A stale worker cannot overwrite a newer result; writes are fenced by attempt ID and lease generation.

Bound queue depth, tenant/tool concurrency and worker resources. When capacity is exhausted, retain visible queued state or return a retryable capacity response; never bypass controls by executing inline in the API.

Retry only classified transient failures with bounded exponential backoff and jitter. Never automatically retry authorization denials, invalid scope, malformed input or approval requirements. On Redis loss, rebuild dispatch from PostgreSQL.
