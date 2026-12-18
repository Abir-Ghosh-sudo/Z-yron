# Security

**Boundary:** reusable security primitives and policy enforcement helpers.

Owns cryptographic helpers, secure secret handling interfaces, input normalization, policy primitives, target-address classification, and security-focused validation contracts when these are shared across bounded contexts.

Project-specific authorization and scope decisions remain in the canonical policy/application use cases. Avoid duplicate policy engines. Security helpers must be deterministic, testable, and fail closed.