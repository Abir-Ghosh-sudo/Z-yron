# Controlled advanced assessment pipeline

## Current integration

The scan API now accepts bounded, sanitized collector observations for the 11 advanced
techniques represented by the evidence-first adapters:

- JWT validation and OAuth/OIDC configuration
- Privilege-boundary checks
- HTTP parser differential telemetry
- Cache poisoning and cache deception telemetry
- Subdomain/provider ownership evidence
- Race-condition and business-workflow invariants
- DNS answer-class transitions
- Information-disclosure canary metadata

The route is mounted at:

- `POST /api/v1/scans/{scan_id}/advanced-observations`
- `GET /api/v1/scans/{scan_id}/advanced-observations`

It requires an authenticated owner, an owned project with an unexpired authorization
attestation, an owned scan, a live immutable scope snapshot, the exact target inside
that snapshot, and the explicit `staging` scope category. Destructive tests are not
supported. The API does not generate exploit payloads or perform active requests;
collector observations are supplied by an authorized harness.

## Orchestration and evidence

Each accepted observation is processed through the orchestration DAG:

1. Technique-specific evidence adapter validates the observation contract.
2. Independent-invariant adapter compares a separately sourced observation when supplied.
3. Deterministic remediation is enriched with owner-scoped RAG citations.
4. A durable PostgreSQL record stores the primary and optional verification fingerprints,
   adapter identities, provenance, confidence and status.
5. Replays are idempotent per scan and combined evidence fingerprint.

Raw credentials, cookies, bearer tokens, private keys and raw response bodies are rejected.
Evidence payloads are bounded to 64 KiB.

## Confirmation boundary

The current API does **not** trust caller-supplied adapter names as authenticated collector
identities. A second observation with a distinct adapter and provenance is retained as
verification lineage, but the resulting finding remains `potential` and confidence is
capped at 0.69. A separately authenticated verifier service and signed collector identity
contract are required before any observation can become a confirmed finding.

## What is not yet full DAST

This integration is an evidence-intake/orchestration layer, not an end-to-end active
scanner. The only network scanner currently wired into the scan worker remains the
passive HTTP metadata adapter. The mTLS sandbox worker is intentionally network-isolated;
it is suitable for offline source/report processing, not for reaching staging targets.
A dedicated egress-controlled scanner network/proxy and pinned scanner image are still
required before deploying a network-capable ZAP/Nuclei-style adapter. Browser crawling,
authenticated identity provisioning, parser differential collection, cache fixtures,
DNS/provider-account verification, race harnesses and stateful business-workflow
collectors still need their own controlled staging implementations and E2E fixtures.

Do not mark the platform as full DAST until those collectors are wired into the scan DAG,
run against vulnerable and secure controlled fixtures, and pass independent regression
verification.
