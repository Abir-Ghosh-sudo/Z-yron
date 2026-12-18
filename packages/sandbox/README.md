# Sandbox

**Boundary:** execution isolation and resource enforcement.

Owns worker process/container lifecycle, CPU/memory/time limits, filesystem restrictions, process restrictions, network egress policy, secret mounting, cancellation, and cleanup.

The sandbox is an enforcement boundary, not a policy authority. It receives a validated job and approved capability set; it must fail closed when policy or scope validation is unavailable. Local deployment must use the same isolation contract as cloud deployment.