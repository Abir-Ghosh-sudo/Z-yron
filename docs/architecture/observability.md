# Observability contract

Every runtime process emits structured logs, metrics and traces with service identity and correlation context.

Propagate correlation ID from ingress through application service, queue, worker attempt, sandbox supervisor and result persistence. Use scan/attempt IDs as bounded dimensions; never use raw URLs, usernames, secrets or arbitrary user input as metric labels.

Required measurements: API rate/latency/error class; database pool saturation and connection errors; queue depth/oldest age/claim latency/lease expiry; worker utilization/duration/timeouts/crashes; sandbox denials/resource terminations; tool invocation counts by stable ID/version; evidence validation outcomes; report failures.

Logs are not an authorization system. Never log secrets, raw tokens, environment dumps or unnecessary evidence payloads. Audit and telemetry access is role-controlled and itself auditable.

Liveness means process alive. Readiness means required dependencies available. Worker health is reported separately; API readiness must not imply scan execution health.
