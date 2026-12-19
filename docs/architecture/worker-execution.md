# Worker and sandbox execution model

The API validates and schedules. A separate worker claims a bounded job and supervises execution. A sandbox contains the scanner/tool process. Untrusted tools never run inside the API process.

Each worker has a distinct service identity with only claim/result permissions. It receives no user passwords, JWT signing keys, database owner credentials or provider secrets.

A job context references scan/attempt IDs, project ID, scope snapshot ID/digest, authorization reference, approved plan digest, tool ID/version, resource budget and correlation ID. It contains no mutable scope override.

Sandbox requirements: non-root execution, dropped capabilities, read-only base filesystem, bounded scratch space, CPU/memory/process/time limits, no host Docker socket, deny-by-default egress, bounded artifact export and secret-redacted logs.

Worker output is untrusted. Validate schema, size, encoding and provenance before persistence. This is a design contract; it does not claim a production worker pool or sandbox is already implemented.
