# Tool Adapters

**Boundary:** typed adapters for explicitly approved security tools.

Owns tool metadata, versioned invocation schemas, capability declarations, bounded input/output normalization, and tool result provenance.

Every invocation is tied to a scan, immutable scope snapshot, deterministic policy decision, approval state where required, sandbox context, and audit record. Tool adapters cannot select arbitrary targets, widen scope, or execute outside the sandbox boundary.