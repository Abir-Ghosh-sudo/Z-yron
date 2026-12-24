# Runtime validation core: verified scope and remaining integrations

This change adds a small set of real, testable runtime-fixture validators to the existing
owner-authorized security-validation endpoint. It does **not** claim that all twelve
requested platform integrations are complete.

## Added and exposed

The existing endpoint `POST /api/v1/projects/{project_id}/security-validation/schema-review`
now accepts these optional fields:

- `jwt_sample_token`, `jwt_jwks_document`, `expected_jwt_issuer`,
  `expected_jwt_audience`: when all are supplied, verify the signature and registered
  claims against exactly one matching key in the supplied JWKS. Only asymmetric
  algorithms are accepted. Token-controlled `jku` and `x5u` locations are never fetched.
  No token claims or token contents are returned. If JWKS is omitted, the existing
  unverified metadata-only result is retained.
- `oidc_discovery_document`, `expected_oidc_issuer`: review a supplied discovery JSON
  fixture, issuer equality and HTTPS endpoint shapes. This does not fetch discovery.
- `oauth_callback`: compare supplied state, issuer and nonce correlation values using
  constant-time comparisons. Authorization codes are never exchanged or returned.
- `graphql_query`: estimate selection depth and field count with strict input bounds.
  Fragment spreads are explicitly marked inconclusive rather than silently undercounted.

The endpoint continues to require an owned project with current attested authorization.

## Example

```json
{
  "jwt_sample_token": "<synthetic-test-token>",
  "jwt_jwks_document": "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"fixture-key\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"...\",\"e\":\"AQAB\"}]}",
  "expected_jwt_issuer": "https://issuer.example.test",
  "expected_jwt_audience": "zyron-staging",
  "graphql_query": "query { viewer { profile { email } } }"
}
```

Use synthetic credentials and staging fixtures only. Do not paste production bearer tokens,
session cookies, client secrets or private keys into source control or reports.

## Not completed by this change

The following still require separate provider, browser, infrastructure and scan-worker work:

1. Live OAuth authorization redirect, PKCE token exchange, refresh/revocation, provider-specific OIDC conformance and verified ID-token nonce handling.
2. Browser-driven session fixation/hijacking tests with isolated browser contexts and provisioned test accounts.
3. IDOR checks scheduled as scan jobs with owner/other identity fixtures and explicit resource ownership policy.
4. Authenticated OpenAPI operation execution and safe per-operation authorization checks.
5. Live GraphQL execution against staging, fragment expansion, alias-aware complexity, resolver cost model and authenticated authorization checks.
6. Subdomain discovery, DNS record inventory, dangling-provider fingerprinting and takeover confirmation. No brute-force or claim attempt is included.
7. Cloud posture adapters for AWS, Azure and GCP using read-only customer credentials and explicit account/region scope.
8. Full semantic AST security rules. Tree-sitter parsing and token heuristics are not equivalent to data-flow/taint analysis.
9. Independent evidence validation against raw observations, target scope, timestamps, adapter identity and replay-resistant provenance. Hash matching alone is not truth verification.
10. A production adapter catalogue covering all 40 techniques. A static catalogue entry is not a dynamic validator.
11. End-to-end scan lifecycle integration for staging adapters, durable progress, cancellation, per-adapter evidence and retry/idempotency.
12. Sandbox execution of approved scan plans. The existing Docker sandbox is isolated but is not yet invoked by the scan executor for these new runtime checks.

## Security properties

- No exploit payload generation or destructive requests are added here.
- The JWKS verifier only uses a caller-supplied trusted key set and pinned issuer/audience.
- Redirects and token-supplied key URLs are not followed.
- OAuth callback correlation is not represented as token exchange or provider authentication.
- GraphQL complexity is a conservative estimate, not a server-side resolver cost proof.
- Findings remain potential/inconclusive until independent evidence validation.
