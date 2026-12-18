# CLI

**Boundary:** operator/developer transport adapter.

The CLI provides commands for project registration, authorization, scope inspection, scan lifecycle, agent connections, and report retrieval. Commands map to the same application use cases exposed by REST and MCP.

The CLI must not implement a second policy engine, bypass server-side authorization, widen scope through flags, or execute tools directly. Scan-starting commands require explicit authorization and an immutable scope reference. Local mode must preserve the same worker/sandbox boundary as cloud mode.

Current status: package scaffold only; command implementation is scheduled for later phases.