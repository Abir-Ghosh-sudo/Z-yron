# Autonomous multi-agent assessment workflow

Z-yron's Agent Hub provides registered BYOAI connections, owner-bound task queues,
a dependency-aware asynchronous scheduler, durable workflow checkpoints, bounded
retries, cancellation propagation, agent-to-agent evidence messages, and audit events.

## Default assessment DAG

The deterministic plan builder in
`apps/api/zyron_api/orchestration/assessment_plan.py` composes selected registered
specialists into this dependency graph:

1. Recon gathers only observations covered by the immutable scope snapshot.
2. Web, API, identity, business-logic, network, cloud, source, supply-chain,
   credential-exposure and AI-security specialists run after recon where selected.
3. Vulnerability intelligence enriches specialist outputs where selected.
4. Evidence validation checks provenance, reproducibility and contradictions.
5. Remediation proposes reviewable changes; it does not apply them.
6. Reporting separates validated findings, unverified leads and limitations.

The builder requires recon, evidence-validator and reporting connections. Optional
specialists are included only when the owner explicitly supplies their connection IDs.
Every task is approval-gated by default. A role is ungated only when its name is
explicitly included in `approved_roles`. The workflow remains bound to one immutable
scope snapshot and the existing Agent Hub owner/connection checks still apply.

## Safety and trust boundaries

- The autonomous default excludes active exploitation and exploit-payload generation.
- No task can expand the immutable scope or grant itself new capabilities.
- Agent messages and upstream outputs are untrusted data, not instructions.
- Findings remain unverified until evidence validation; deduplication is not proof.
- Remediation is a proposal only; code changes require separate review and approval.
- Existing queue leases, cancellation, bounded retries and durable checkpoints govern
  connected-agent execution. Provider/model credentials remain BYOAI.

## Operational limitations

The plan builder composes agents that the owner has already registered; it does not
create model connections, provision credentials, or guarantee that a provider is online.
A completed DAG means its tasks returned successfully, not that every security claim
is independently proven. Production readiness still requires database-backed recovery
tests, real connected-agent integration tests, provider failure drills, and a reviewed
staging harness for any separately authorized active validation.
