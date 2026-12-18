# Common

**Boundary:** cross-cutting technical primitives.

Owns structured logging interfaces, typed errors, configuration primitives, clocks, correlation IDs, serialization helpers, and shared test utilities.

Must not own project workflows, authorization decisions, scope policy, scan orchestration, or provider-specific behavior. Keep dependencies small and avoid turning Common into a miscellaneous business-logic package.