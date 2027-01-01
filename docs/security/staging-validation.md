# Isolated staging validation

The staging validator is a separate, opt-in proof-of-control channel. It sends one
fixed HTTPS GET request to
`/.well-known/zyron-staging-validation` on an exact origin listed in
`ZYRON_STAGING_ALLOWED_ORIGINS`. It does not send exploit payloads, follow redirects,
or use state-changing HTTP methods.

The staging application must implement the contract and return JSON containing the
request's exact `nonce`, exact `check_id`, and
`result: "safe_control_verified"`. A nonce mismatch, oversized response, timeout,
redirect, non-200 status or malformed response fails closed.

Supported check IDs are fixed: SQLi control, XSS control, SSRF control, SSTI control,
command-injection control, authorization control and session control. The endpoint
is a staging fixture/proof contract, not a general-purpose vulnerability scanner.
The API caller must supply an existing authorization record ID; deployment policy
must bind that record to the staging origin and approved test window before exposing
the validator to users.

Configure only dedicated staging origins, for example:
`ZYRON_STAGING_ALLOWED_ORIGINS=https://security-staging.example.test`

Never add production origins or wildcard hostnames. The proof endpoint must be
deployed in a dedicated staging application and return a nonce-bound result only
when its corresponding safe test fixture has passed. Unit tests use an in-memory
HTTP transport and do not contact a real target.
