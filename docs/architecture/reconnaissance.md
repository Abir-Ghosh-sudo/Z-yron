# Reconnaissance coverage and authorization boundaries

Z-yron reconnaissance is a non-destructive, scope-bound metadata collection stage.
Every target origin is checked against the immutable authorization snapshot before
probing. Subdomain candidates are considered only when the target's
`allow_subdomains` flag is true. Resolved destinations must pass the shared
public-address validation policy and HTTP transport pins the validated address.

## Implemented collection

- A and AAAA address resolution, with complete answer-set public-address validation.
- PTR lookup for resolved addresses.
- Bounded DNS queries for CNAME, MX, NS, TXT, SOA and CAA records.
- A bounded candidate-based subdomain check, with a maximum of 64 candidates and
  bounded concurrency. This is not exhaustive enumeration.
- TCP reachability for the exact port represented by the authorized HTTP(S) origin.
- Header-only GET probes for a fixed set of common discovery paths, API schema
  locations, health/status endpoints and well-known metadata.
- Technology metadata from HTTP response headers.
- A normalized in-memory asset graph linking the authorized hostname, resolved IPs
  and discovered subdomains.
- Explicit coverage and limitation metadata in every result.

## Deliberate limits

The current scope schema authorizes HTTP(S) origins, not arbitrary port ranges.
Therefore reconnaissance does not sweep ports or fingerprint arbitrary services.
It does not perform DNS zone transfers, brute-force wordlist enumeration, external
certificate-transparency scraping, recursive crawling, JavaScript parsing, response
body extraction, authenticated crawling, or sitemap/robots parsing. Those features
must not be represented as completed until a separate authorization model, safe
transport, data-retention policy and end-to-end tests exist.

A DNS record or responding hostname is an observation, not proof that the user owns
the asset. All discovered subdomains remain observations under the explicit
subdomain authorization flag; the result does not expand scope automatically.

## Safety invariants

- No redirects are followed.
- No response bodies are read.
- No credentials or cookies are sent.
- No forms, payloads or state-changing requests are submitted.
- No target outside the immutable scope is probed.
- Private, loopback, link-local, reserved and otherwise non-global resolved addresses
  are rejected by the shared network policy.
- A planned or discovered asset is not automatically considered authorized for
  vulnerability testing.
