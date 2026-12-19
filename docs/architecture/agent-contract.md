# Agent runtime contract

Agents are bounded reasoning components for planning, triage, interpretation and remediation guidance. They are not authorization principals or trusted execution engines.

Inputs are minimized: task, immutable scope projection, allowed capability descriptions, policy constraints and selected evidence references. Exclude secrets and unrelated tenant data.

Outputs are typed proposals containing plan summary, requested capability IDs, exact target references, rationale, risk classification and evidence references. Validate schema and pass every proposal through deterministic policy.

Agents must not expand scope, invent authorization, invoke arbitrary shell commands, select unregistered tools, suppress contradictory evidence, label hypotheses as confirmed findings or access cross-tenant data.

Sensitive actions require approval bound to exact plan/scope digests, requester, approver and expiry. Material plan changes invalidate approval. Core policy and lifecycle work without model access.
