# Advanced Runtime Validation Adapters

This package adds technique-specific, evidence-first validators for JWT, OAuth,
privilege escalation, HTTP request parser differentials, cache poisoning, cache
deception, subdomain takeover, DNS rebinding, race conditions, business-logic
invariants, and information disclosure.

## Safety boundary

The adapters consume bounded, sanitized observations produced by a separately
authorized collector. They do not open sockets, resolve DNS, send HTTP requests,
exchange OAuth codes, mutate application data, execute payloads, or interact with
cloud-provider control planes. Request-smuggling, cache, race, and workflow checks
require isolated staging harnesses. DNS checks require a controlled domain and
passive resolver/provider observations. A dangling CNAME by itself is inconclusive.

## Evidence lifecycle

1. The collector binds observations to a project, scope, target, adapter identity,
   timestamp, and provenance.
2. Each technique adapter checks its own invariants; no generic regex determines
   exploitability.
3. Evidence starts with `status="potential"`.
4. `independently_verify` requires a second observation from a distinct adapter,
   bound to the same project, scope, and target.
5. Only a reproducible non-clean result becomes `confirmed`. Missing, conflicting,
   or non-reproducible evidence remains potential/inconclusive.

Evidence contains fingerprints and metadata only. Raw tokens, cookies, private
keys, authorization headers, and response bodies are rejected.

## Technique-specific signals

| Technique | Required validation signal |
|---|---|
| JWT | Signature, issuer, audience, algorithm/key trust, expiry |
| OAuth/OIDC | State, PKCE S256, exact redirect URI, issuer, nonce, audience |
| Privilege escalation | Paired identity/role access comparison against control |
| HTTP request smuggling | Staging parser telemetry differential and connection reuse |
| Cache poisoning | Stable cache key with a response difference attributable to an unkeyed input |
| Cache deception | Personalized response incorrectly classified/cacheable under a static-suffix route |
| Subdomain takeover | Passive dangling-service evidence plus independent ownership proof |
| DNS rebinding | Controlled-domain resolver observations showing address-class transition |
| Race condition | Repeated staging runs violating a declared invariant, with control runs |
| Business logic | Expected-vs-observed workflow transition compared with a control identity |
| Information disclosure | Sanitized metadata names or a known synthetic canary, never raw secrets |

## Integration status

These are validation primitives, not a live scanner or a claim of complete DAST
coverage. Production collectors must be implemented separately, must enforce the
existing immutable authorized-scope policy, and must persist signed evidence through
the existing evidence store. Do not mark a technique fully operational until those
collectors, API integration, persistent replay protection, and end-to-end tests exist.
