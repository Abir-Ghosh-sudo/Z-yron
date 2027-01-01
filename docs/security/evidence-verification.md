# Evidence verification and finding adjudication

## Evidence intake

Every finding observation is persisted as a bounded JSON record with a stable finding identity, evidence hash, source identifier, check identifier, outcome, confidence and timestamp. Replays are idempotent by (scan_id, evidence_hash). A transaction-scoped advisory lock serializes recomputation for one finding so concurrent workers cannot overwrite each other's evidence aggregation.

Raw credentials, authorization headers, cookies, tokens, passwords and raw response bodies are rejected by the advanced observation validator. Evidence records retain sanitized facts and fingerprints rather than secrets or full sensitive payloads.

## Independent verification trust

A caller-supplied independently_verified=true field is not trusted. Promotion requires a detached HMAC-SHA256 attestation from a verifier identity listed in ZYRON_EVIDENCE_VERIFIER_IDS, signed with the server-side ZYRON_EVIDENCE_VERIFIER_HMAC_KEY (minimum 32 UTF-8 bytes).

The signature authenticates canonical JSON containing the finding identity, source ID, check ID, outcome and SHA-256 hash of the exact sanitized evidence. Changing the target, source, check, outcome or evidence invalidates the signature. The HMAC key must be provisioned only to the isolated verifier and API secret stores; it must never be committed or returned by an API. Without a configured key and allowlisted verifier, observations remain unverified and confidence is capped at 0.69.

## Adjudication

Evidence is deduplicated by its stable hash. Repeated observations from one source do not increase independent-source counts. Supporting and refuting observations are tracked separately, including conflicting observations from the same source. A finding becomes confirmed only when trusted verifier evidence supports the same invariant, no trusted refutation conflicts, and the resulting support confidence reaches the confirmation threshold. Verified refutation-only evidence can move a finding to false_positive; conflicting or insufficient evidence remains potential.

Manual analyst triage is separately audited and remains available through the owner-scoped finding status endpoint. A manual status change is an analyst decision, not a machine verification attestation.

## Reports and access control

Finding lists, evidence records, reports and audit events are filtered through the scan owner. Status changes and evidence insertion append audit events in the same database transaction as the corresponding mutation. Reports identify record limits and describe that their content is limited to persisted evidence.

## Operational requirements

- Provision a unique verifier identity and at least 32-byte random HMAC key via the deployment secret manager.
- Configure ZYRON_EVIDENCE_VERIFIER_IDS as a comma-separated allowlist.
- Do not expose the HMAC key to user-controlled agent runtimes.
- Rotate verifier keys through a coordinated verifier/API deployment.
- Keep active DAST collection limited to immutable authorized scopes and isolated staging infrastructure; evidence ingestion itself does not authorize active probes.
