# Orchestration

**Boundary:** planning and bounded workflow coordination.

Owns task graphs, dependency ordering, scheduling contracts, retries, timeout handling, cancellation propagation, and agent/tool dispatch coordination.

Orchestration consumes approved scope and capability contracts. It cannot decide authorization, widen scope, bypass approval gates, or treat model/agent output as a policy decision.