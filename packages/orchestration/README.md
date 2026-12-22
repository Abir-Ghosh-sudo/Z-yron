# Multi-Agent Orchestration

Z-yron orchestration is a policy-bound DAG runtime coordinating specialist agents.

## Runtime

- apps/api/zyron_api/orchestration/models.py: immutable workflow/task contracts, dependency validation and cycle detection.
- engine.py: async dependency-aware scheduler with bounded concurrency, deadlines, shared completed results, retries and terminal dependency blocking.
- recovery.py: capped exponential retry; authorization and policy failures are never retried.
- collaboration.py: evidence-first finding merge with stable fingerprints and agent provenance. Findings remain unverified until independent validation.
- langgraph_adapter.py: LangGraph StateGraph adapter. Install LangGraph in the worker environment to enable it; the core scheduler does not require a model provider.

## Safety and semantics

Executors receive (task, completed_results, immutable_scope_snapshot_id). They must call server-side policy gates before tools. Model output cannot expand target scope, credentials, capabilities or permissions. Active testing is approval-gated and rejected by default. Tasks run only after dependencies succeed; independent tasks run concurrently up to max_concurrency (1–16). Timeouts and transient errors retry at most five attempts with capped exponential backoff. A failed dependency blocks downstream work. Event records include attempts, duration and safe error codes.

This package provides the workflow engine and LangGraph adapter; it is not a hosted agent service. Provider credentials remain user-managed. Durable checkpointing, remote agent transport and production deployment wiring remain separate operational requirements before claiming crash-resumable production orchestration.
