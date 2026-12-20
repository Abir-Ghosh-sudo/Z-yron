# Scan worker runtime contract

The scan queue is PostgreSQL-backed. Workers claim one row using `FOR UPDATE SKIP LOCKED`, receive a time-bounded lease, and must renew that lease while an executor is active. Every stage transition and terminal update is fenced by both `scan_id` and `lease_owner`; a worker whose lease has expired cannot finalize a scan reclaimed by another worker.

## Lifecycle

1. Claim an available queued scan or a scan with an expired active lease.
2. Move it to `running` only while the claim lease is valid.
3. Execute through an injected asynchronous executor.
4. Renew the lease while the executor is active.
5. Move to `validating`, then `completed`, while still owning the lease.
6. On executor failure, retry with bounded delay until `max_attempts`, then fail.

## Safety boundary

The queue is infrastructure, not authorization. An executor must load the immutable scope snapshot using the scan owner, re-check the authorization expiry, enforce the scope allowlist, resolve and validate every destination, pin the validated address for the connection, and enforce per-tool timeouts and resource limits. It must not trust agent-generated target URLs or policy decisions.

No network-capable executor is registered by this module. The worker service is an executor contract and lifecycle primitive; it does not make queued scans execute by itself. Deployments must not start a worker until a reviewed, scope-enforcing executor is wired in. This is intentional fail-closed behavior, not a claim of active scanning support.
