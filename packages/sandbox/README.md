# Sandbox runtime

The API sandbox package provides a hardened Docker argv policy and an async
supervisor. The supervisor never invokes a shell, bounds captured stdout/stderr,
and stops the named container when its wall-clock deadline expires or the
calling task is cancelled.

A production deployment must pin the scanner image by SHA-256 digest and ensure
the Docker daemon is isolated from the API host. Do not mount the Docker socket
into scanner containers. The runtime currently targets a Docker-compatible CLI;
daemon-level policy and host kernel hardening remain deployment responsibilities.
