# Model Gateway

**Boundary:** optional Bring Your Own AI provider integrations.

Owns provider configuration, model capability metadata, normalized request/response contracts, timeout/retry/rate-limit handling, and provider-specific adapters. Supported provider, local CLI, and MCP integrations must be isolated behind this boundary.

No provider SDK is imported outside this package. Model Gateway is optional: API startup, authorization, scope, deterministic policy, and non-AI workflows must continue when no model is configured. Model output is untrusted and never authorizes an action.