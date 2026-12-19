# Failure classification and retry policy

Classes:
- Permanent input failure: invalid schema, unknown tool or invalid target. No retry.
- Authorization/policy denial: expired authorization, ownership failure, scope mismatch or missing approval. No automatic retry.
- Capacity failure: retain queued state or return retryable capacity response.
- Transient dependency failure: retry only when operation is idempotent.
- Tool failure: classify non-zero exit, crash, timeout or malformed output; do not assume retry is safe.
- Internal defect: record correlation metadata, alert operators and hide stack traces from clients.

Retries are bounded, use exponential backoff with jitter and have an overall deadline. Each attempt has a unique ID. Writes are idempotent and fenced against stale attempts.

Cancellation is a durable transition. Workers terminate the sandbox within a bounded grace period. A cancelled attempt cannot later overwrite the scan as completed.

Never bypass policy, sandboxing, audit or authorization because a dependency is unavailable. Optional model failure may disable reasoning, not deterministic controls.
