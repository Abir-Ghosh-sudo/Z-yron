# Core

**Boundary:** framework-neutral domain contracts.

Owns stable identifiers, domain entities/value objects, authorization references, immutable scope snapshots, scan lifecycle states, policy decision contracts, evidence/finding contracts, and versioned internal event/job envelopes.

Must not import FastAPI, Pydantic transport schemas, PostgreSQL/Redis drivers, provider SDKs, UI code, or concrete tool implementations. Domain validation belongs here only when it is deterministic and independent of infrastructure.

This package is a contract boundary today; extraction from the existing API is incremental and must preserve compatibility.