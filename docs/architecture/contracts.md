# Shared Contracts

This document defines cross-adapter contracts. It is framework-neutral: REST, MCP, CLI, and worker entry points call the same application operations.

## Principal context

A principal is established by authentication middleware or a trusted local identity adapter. It contains a stable subject/user ID, granted permissions, authentication method, and correlation ID. Request payloads must never override the principal's owner ID.

## Project contract

A project has an immutable project ID, owner ID, normalized name and project kind, registered repository URL and/or target origins, explicit authorization declaration state and expiry, independent ownership verification state and timestamp, and created/updated timestamps.

Project registration is metadata-only. It does not imply permission to scan and does not trigger cloning, DNS resolution, or network probes.

## Scope contract

A scope snapshot is immutable and bound to project ID and owner ID, explicit authorization reference and authorized-by identity, validity interval, normalized target origins and permitted subdomain rules, allowed test categories and ports, request-rate and concurrency bounds, snapshot ID, and integrity digest.

A scope cannot be widened by an agent, model, tool, MCP client, CLI flag, or worker retry. A changed target set requires a new authorization/scope record.

## Scan job envelope

A future execution job must contain at minimum:
- schema version;
- scan ID and idempotency key;
- requesting principal/owner ID;
- project ID;
- immutable scope snapshot ID and digest;
- authorization reference and expiry;
- policy version;
- selected tool IDs and pinned tool versions;
- approved action set and approval references;
- correlation ID and creation timestamp.

The worker loads authoritative project and scope records and revalidates every security-sensitive field. The job envelope is a reference and integrity boundary, not a substitute for authoritative storage.

## Policy decision

A policy decision is deterministic and records allow/deny/require-approval outcome, policy version, principal and permission context, project and scope IDs, proposed action/tool and target, reason codes, timestamp, and correlation ID.

An agent may submit a proposed action. Only the policy engine can produce the authoritative decision.

## Evidence record

Evidence includes evidence ID and scan ID, scope snapshot ID, tool ID and version, target identifier, capture timestamp, content digest and storage reference, provenance and validation status, and redaction classification.

Raw secrets, session tokens, challenge tokens, and unrelated personal data must not be stored in evidence.

## Finding contract

A finding must reference one or more evidence records and include a stable rule ID, severity, confidence, affected asset, validation state, and remediation guidance. Unvalidated agent output is a candidate, not a confirmed finding.

## Event envelope

Internal events use a versioned envelope with event ID, event type, schema version, occurred-at timestamp, correlation ID, actor ID where applicable, aggregate type and ID, and typed payload.

Events are not authorization tokens. Consumers must reload authoritative state before sensitive actions.

## Transport mapping

- REST maps JSON request/response schemas to application commands/results.
- MCP maps tool arguments to the same commands/results and applies authenticated principal mapping.
- CLI maps flags/config to the same commands; it does not bypass server policy.
- Worker messages map to versioned internal job contracts and are validated before execution.

Errors should have stable machine-readable codes, safe user-facing messages, and correlation IDs. Internal stack traces and secrets never cross transport boundaries.
