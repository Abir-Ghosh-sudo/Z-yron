# Runtime assessment integration foundation

This change adds fail-closed building blocks for future live adapters. It does **not** claim that the 11 requested integrations are complete.

## Implemented in this branch

- Immutable scope object with expiry and owner/project binding.
- HTTPS-only URL normalization with exact-host matching and optional explicitly authorized subdomain matching.
- Default safe-probe contract: GET/HEAD/OPTIONS only, no request body, bounded timeout/response size, and no raw credential headers.
- Signed evidence envelope bound to scope, project, target, technique, adapter, adapter version, timestamp, and request/response fingerprints.
- Independent verification function that checks digest, HMAC signature, age, scope binding, and one-time replay consumption through a persistent-store protocol.
- Tests for scope boundaries, unsafe probe rejection, evidence tampering and replay.

## Not implemented by this foundation

The following require dedicated adapters and integration tests and must remain reported as unavailable until those tests pass:

| Capability | Remaining operational work |
|---|---|
| OAuth/OIDC | Provider registration, authorization-code + PKCE exchange, nonce/state lifecycle, token endpoint, ID-token validation and trusted JWKS refresh |
| Browser sessions | Playwright worker, isolated provisioned identities, session rotation/fixation checks and cookie lifecycle assertions |
| IDOR | Scan lifecycle task, two or more provisioned identities, resource ownership oracle and differential request execution |
| Authenticated OpenAPI | Secret-provider integration, schema operation planning, per-operation safe request policy and response evidence |
| Live GraphQL | Staging-only authenticated query execution, server-side cost/depth limits and resolver-aware result analysis |
| Subdomain takeover | Scope-authorized passive enumeration, DNS/CNAME validation, provider fingerprint confidence and independent proof without claiming resources |
| Cloud posture | Separate read-only AWS, Azure and GCP credential adapters, account/tenant/region allowlists and evidence normalization |
| Semantic AST/data-flow | Pinned parser runtimes, language-specific symbol resolution, source-to-sink taint propagation and fixture corpus |
| Independent evidence | Separate verifier service/key custody, durable atomic replay store, adapter attestation and scan lifecycle gating |
| 40 DAST techniques | Forty independently implemented adapters with safe staging fixtures, explicit prerequisites, evidence rules and per-technique tests |
| Sandbox integration | Connect scan executor to sandbox supervisor, pin images by digest, configure seccomp/AppArmor profiles, enforce cleanup and validate cancellation under CI |

## Security invariants

1. A catalogue item or adapter interface is not proof of runtime coverage.
2. All active requests must be bound to a current immutable authorization snapshot.
3. Live credentials are injected by a secret provider and never stored in evidence.
4. No production exploit payloads, destructive writes, resource claiming, or session theft are permitted.
5. A finding is confirmed only after independent evidence verification.
6. Missing provider credentials, browser binaries, cloud permissions, or staging fixtures result in an explicit skipped/unavailable state, never a green result.

## Deployment requirements before enabling active adapters

- Dedicated staging target(s) explicitly attested by the project owner.
- Per-provider test applications and test identities.
- Read-only cloud roles scoped to named accounts/subscriptions/projects.
- Secret manager integration with short-lived credentials.
- Isolated Docker worker with pinned scanner image, no host networking, seccomp, AppArmor, CPU/memory/PID/time/output limits, and a persistent cancellation channel.
- A separate evidence-verifier key and durable atomic replay store.

The runtime_assessment.py helpers are primitives, not a complete scan executor.
