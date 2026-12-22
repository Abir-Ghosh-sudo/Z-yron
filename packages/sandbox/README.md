# Z-yron sandbox runtime

The API sandbox package provides a fail-closed Docker invocation policy and an async supervisor for short-lived scanner workloads.

## Enforced container boundary

- Immutable SHA-256 image references; no implicit image pulls at execution time.
- No network, published ports, host mounts, volumes, or Docker socket mounts.
- Read-only root filesystem and a bounded /tmp tmpfs with noexec, nosuid, and nodev.
- All Linux capabilities dropped; no-new-privileges enabled.
- Docker default seccomp and AppArmor profiles.
- Non-root UID/GID 65532, bounded memory/CPU/PIDs, swap capped to memory.
- Bounded stdout/stderr, bounded wall-clock execution, and kill-on-timeout/cancel.
- Container names are restricted to the zyron- namespace before cleanup.

## Deployment security boundary

The API process must not receive access to the host Docker socket. Run sandbox execution in a dedicated, disposable worker host or VM with a dedicated Docker daemon. Prefer a mutually authenticated remote Docker endpoint on a private network, or an equivalent isolated execution service. Do not expose an unauthenticated Docker TCP socket. The worker must have no production credentials, no access to application databases, and no host bind mounts for untrusted workloads.

The runtime expects a Docker-compatible CLI and a reachable daemon. Container flags are defense in depth, not a substitute for kernel/VM isolation. For hostile multi-tenant workloads, use a dedicated VM or microVM boundary (for example, a hardened Firecracker/Kata-style worker) rather than sharing the API host kernel.

## Current limitations

This module is an execution supervisor and policy layer, not a complete hosted multi-tenant execution service. Workspace input/output transfer, job scheduling, worker provisioning, daemon mTLS configuration, image build/signing/attestation, and end-to-end isolation testing against a real Docker daemon must be completed before production multi-tenant launch. No claim of production certification is made.
