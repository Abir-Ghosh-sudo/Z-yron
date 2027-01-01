# Scan worker runtime

The scan queue is PostgreSQL-backed. Workers claim one row using `FOR UPDATE SKIP LOCKED`, receive a time-bounded lease, and renew it while an executor is active. Every stage transition and terminal update is fenced by both `scan_id` and `lease_owner`; a worker whose lease expires cannot finalize a scan reclaimed by another worker.

## Implemented executor

The first production-wired executor is deliberately narrow and passive:

- Loads the immutable scope snapshot using both the snapshot ID and authenticated scan owner.
- Revalidates authorization expiry and exact origin scope before each request.
- Resolves DNS, rejects the entire answer set if any address is non-global, and connects to a validated IP address directly. HTTPS retains hostname SNI and certificate verification.
- Sends one bounded `HEAD /` request per authorized origin. It does not follow redirects, submit payloads, crawl paths, or execute target code.
- Enforces the scope's request rate and an eight-second per-request timeout.
- Persists structured evidence and potential findings for missing HTTP security headers.
- Never treats a finding as confirmed solely from a missing header.

The scan worker and transactional outbox dispatcher are part of the default Docker Compose stack. `docker compose up --build` starts them after migrations and PostgreSQL/Redis health checks. The sandbox worker remains opt-in because it requires a dedicated worker host and mTLS certificates.

## Current coverage boundary

The currently executable scanner is passive HTTP response metadata. Scope-aware planning now selects that adapter only for explicitly authorized passive mode, records unsupported technique coverage, and creates a dependent local evidence-review agent task. The local review computes conservative confidence, leaves findings as potential without independent verification, and attaches deterministic remediation enriched with owner-scoped RAG citations when available. The 41-technique catalogue is not equivalent to 41 operational scanners. Active DAST, browser crawling, identity-backed authorization testing, parser differential testing, cache behavior testing, DNS/provider verification and stateful workflow checks still require dedicated collectors and controlled staging end-to-end tests.

## Lifecycle

1. Claim an available queued scan or a scan with an expired active lease.
2. Move it to `running` only while the claim lease is valid.
3. Load and enforce the immutable owner-scoped authorization snapshot.
4. Execute the passive check, persisting evidence and potential findings.
5. Renew the lease while execution is active.
6. Move to `validating`, then `completed`, while still owning the lease.
7. On executor failure, retry with bounded delay until `max_attempts`, then fail.

Agents and model output never grant authorization or choose network destinations.


## Optional remote sandbox scanner stage

When ZYRON_SANDBOX_SCAN_ENABLED is true, execute_scan dispatches the operator-configured, digest-pinned scanner command through the mTLS sandbox client before the ordinary planned scanner DAG. The context is derived from the immutable owner-bound scope snapshot. The call remains inside the scan executor coroutine, so the PostgreSQL worker lease heartbeat governs its lifetime. Lease loss cancels the request and triggers remote container termination. A remote scanner result is persisted as untrusted execution evidence only; a parser/verifier must separately validate any findings.
