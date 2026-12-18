# Architecture

Z-yron starts as a modular monolith with separate API, worker and sandbox processes. The control plane owns projects, authorization, policy decisions and audit records. The execution plane runs approved tools in isolated sandboxes. Agent outputs are proposals; deterministic policy is authoritative.

Scan lifecycle: project → target → authorization → immutable scope snapshot → plan → policy gate → sandboxed execution → evidence collection → independent validation → findings → remediation guidance → report.

See [Project Registry and Authorization Boundary](project-registry.md) for developer-owned project onboarding and its current trust limitations.
