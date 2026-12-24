# Security validation engine

## Implemented capabilities

- Static source heuristics: potential indicators only; no source execution.
- Python AST checks for the currently implemented Python call patterns.
- Optional Tree-sitter syntax parsing for JavaScript, TypeScript, TSX, Java and Go. Parser absence and syntax errors are reported explicitly; parsing alone is not a vulnerability finding.
- Offline OpenAPI 3.x JSON/YAML review. YAML requires PyYAML in the runtime.
- Offline GraphQL SDL/introspection response review.
- OAuth/OIDC client configuration review for exact HTTPS redirects, PKCE S256, state and authorization-code flow.
- JWT compact-token metadata review. The helper intentionally does not verify signatures and must never be used for authentication.
- Session cookie attribute review without retaining cookie values.
- Provisioned-principal authorization comparison for IDOR/privilege-boundary checks. The caller must supply test identities and an explicit expected access matrix.
- Evidence SHA-256 integrity verification. A matching digest proves integrity of the supplied record, not the truth of its contents or exploitability.
- Single authorized HTTPS host DNS/TLS inspection with public-address validation, pinned connection, SNI and certificate verification.

## API

POST /api/v1/projects/{project_id}/security-validation/schema-review

Example request:

```json
{
  "openapi_document": "{\"openapi\":\"3.0.3\",\"paths\":{}}",
  "graphql_document": "type Query { health: String }",
  "oauth_configuration": {
    "redirect_uris": ["https://app.example.test/callback"],
    "pkce_required": true,
    "pkce_method": "S256",
    "state_required": true,
    "response_type": "code"
  }
}
```

The endpoint requires an owned project with current attested authorization. It performs offline document review and makes zero network requests. Optional session_cookie_header and jwt_sample_token fields enable cookie attribute review and unverified JWT metadata inspection; only synthetic samples should be supplied.

Existing advanced-source-analysis now reports parser status for supported polyglot file extensions. Install apps/api/requirements-security-ast.txt for Tree-sitter grammar support.

## Authorized DNS/TLS API

POST /api/v1/projects/{project_id}/security-validation/transport

Requires an owned project, a current scope snapshot owned by the caller, and an origin included in that snapshot. Performs one verified TLS handshake after public-DNS validation and pins the connection to the validated address. It sends no HTTP request. It does not enumerate subdomains or inspect cloud provider accounts.

## Explicit non-capabilities

This work does not claim complete DAST coverage of all 40 catalogue techniques. It does not brute-force subdomains, enumerate cloud accounts, exploit vulnerabilities, bypass authentication, mutate user roles, or run destructive tests. It does not perform full OAuth provider discovery, JWT cryptographic verification, browser-driven session flows, GraphQL live introspection, authenticated OpenAPI fuzzing, HTTP request smuggling, cache poisoning, race-condition exploitation or automated patch application.

Runtime IDOR/privilege validation requires provisioned test identities and a separately injected, scope-enforcing probe. The scan executor remains passive HTTP metadata inspection until safe staging adapters are wired into the scan lifecycle.