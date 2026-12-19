# Scan lifecycle contract

## Target state machine
requested → validating → queued → running → collecting → validating_evidence → completed

Terminal alternatives are rejected, cancelled and failed. A retry is a new attempt linked to the scan, not an undocumented transition from a terminal state.

## Transition gates
- requested to validating: identity, ownership and request schema.
- validating to queued: current authorization, immutable scope, approved plan and available capacity.
- queued to running: worker claims with lease and attempt identity.
- running to collecting: tool ends or reaches bounded stop condition.
- collecting to validating_evidence: raw output is retained as untrusted evidence.
- validating_evidence to completed: validators classify evidence and findings persist.

Cancellation is an authorized durable transition. Failures record safe reason codes and attempt metadata. State transitions use compare-and-set/version checks.

A scan references one immutable scope snapshot and authorization context. Plans cannot add targets after approval. Scope/authorization changes require a new request and snapshot.

This is the target contract; existing scan API/persistence foundations do not prove the complete worker-driven state machine is operational.
