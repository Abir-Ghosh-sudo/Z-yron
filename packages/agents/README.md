# Agents

**Boundary:** specialist agent contracts and capability metadata.

Owns agent identity, role descriptions, capability declarations, typed task input/output contracts, and normalized proposal formats. Specialist roles include Commander, Planner, Recon, Code Audit, Web Security, API Security, Identity, Business Logic, Cloud, Supply Chain, AI Security, Evidence Validator, Remediation, Regression, and Reporting.

Agents are untrusted proposal producers. They do not grant authorization, widen scope, access persistence directly, execute arbitrary shell/network operations, or override deterministic policy.

The existing API Agent Hub remains the current connection-management implementation. This package is a target contract boundary, not a claim that all agent runtimes are implemented.