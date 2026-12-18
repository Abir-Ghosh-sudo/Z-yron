# Worker

**Boundary:** execution-plane process.

The worker consumes validated job envelopes and runs approved plans outside the FastAPI API process. Before execution it reloads authoritative project/scope/authorization records and rechecks owner, expiry, scope digest, target boundary, policy version, approval state, and tool allowlist.

The worker dispatches only typed tool adapters through the sandbox boundary. It records lifecycle transitions and evidence provenance, supports cancellation/time/resource limits, and fails closed when policy or persistence is unavailable.

No live scan execution is enabled by this README. Current status: package scaffold only; worker implementation and isolated deployment are scheduled for later phases.