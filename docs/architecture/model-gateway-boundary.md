# Optional model gateway boundary

The model gateway is an optional BYOAI integration boundary that normalizes provider request/response formats for agent workloads.

Only this boundary handles provider credentials. Inject credentials at runtime from a secret manager/environment; never return them to clients, write them to audit events or include them in worker jobs.

Routing uses configured provider/model capability, context limits, policy and explicit operator preference. No provider is enabled merely because an adapter exists. No silent fallback may send data to another provider.

Classify and redact data before prompts leave the deployment boundary. Exclude secrets, session tokens and unrelated tenant data. Provider timeout, quota exhaustion or invalid credentials cause bounded optional-agent failure. Authentication, authorization, scope policy and deterministic validators work without model access.

A package seam/documentation is not proof of a complete production gateway or provider implementation.
