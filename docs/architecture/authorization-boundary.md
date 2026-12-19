# Authorization and policy boundary

Authorization is deterministic application policy, never an LLM decision. Agents may propose actions; policy code decides whether they are permitted.

Before queueing and immediately before execution, verify authenticated requester, permission, project ownership/delegation, authorization status and expiry, immutable scope digest, target/port/protocol/path, tool capability and risk, rate/concurrency/resource budgets, and required human approval.

Missing, expired, ambiguous or unverifiable authorization is a deny. The approved scope snapshot is immutable. Agents and tools receive read-only projections. Scope expansion is never an automatic retry or remediation behavior.

Audit records include requester, approver, policy version, scope digest, tool identity/version, decision, reason code and timestamp. Exclude secrets and unnecessary personal data.

A user attestation records a declaration; it is not independent proof of domain, repository or infrastructure ownership.
