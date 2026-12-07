# Authorization and scope policy

Z-yron must fail closed. Every future scan worker must receive a frozen
`ScopeSnapshot` and call `enforce_scope` immediately before each target action.

## Current foundation

- Only explicit HTTP(S) origins can be declared.
- Credentials, paths, query strings and fragments are rejected in origin declarations.
- Subdomains are excluded unless explicitly enabled for that origin.
- Authorization declarations require a reference, named author, explicit confirmation,
  and timezone-aware expiry.
- Expired authorization is rejected both when creating a snapshot and when enforcing it.
- Snapshots are immutable and receive a deterministic SHA-256-derived identifier.
- Destructive testing is hard-disabled in the snapshot schema.
- Request rate is bounded to 1–120 requests per minute.

## Important limitations

The authorization declaration is an auditable user assertion, not independent proof of
ownership or legal permission. A production workflow must retain supporting evidence,
authenticate the approving user, persist snapshots, and require human approval for
sensitive actions. DNS resolution, IP-range scope, redirects, proxy behavior and network
egress controls must be enforced by the isolated worker before active scanning is enabled.

Do not treat a valid scope snapshot as permission to perform destructive testing.
