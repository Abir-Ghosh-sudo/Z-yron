# Dedicated sandbox worker deployment

Z-yron's sandbox execution service is deliberately separated from the API process.

## Local isolated development

1. Create a private TLS directory outside version control. It must contain:
   - `server.crt` and `server.key`: worker HTTPS identity.
   - `client-ca.crt`: CA certificate used to validate API client certificates.
   - Set `ZYRON_SANDBOX_ALLOWED_CLIENT_CNS` to the exact comma-separated Common Name(s) on permitted API client certificates. CA trust alone is not sufficient; all other CA-signed clients are rejected.
2. Export `ZYRON_SANDBOX_TLS_DIR` to that directory.
3. Start the worker on a machine whose Docker daemon is disposable and isolated:

   ```bash
   docker compose --profile sandbox up --build sandbox-worker
   ```

4. Configure the API's mTLS client with `ZYRON_SANDBOX_WORKER_URL`, `ZYRON_SANDBOX_CA`, `ZYRON_SANDBOX_CLIENT_CERT`, and `ZYRON_SANDBOX_CLIENT_KEY`.

The Compose profile mounts the local Docker socket into the sandbox-worker container only. Never mount it into the API container.

## Production requirements

Run the worker on a dedicated disposable VM/worker pool with a local Docker daemon. The worker container has privileged access to that daemon's control socket; therefore the host must not share trust boundaries, credentials, networks, or persistent storage with production API/database systems. Firewall the mTLS listener to API client identities only. Use a separate daemon per worker host, immutable preloaded scanner images, host-level egress controls, patched kernel/container runtime, log/metrics collection, and automated host replacement.

The worker enforces mTLS client authentication plus an exact client-certificate CN allowlist, a bounded HTTP handler pool and socket read timeout, strict JSON request schema and maximum request size, SHA-256 workspace integrity, safe tar extraction (regular files/directories only; no symlinks/hardlinks/devices), bounded expanded bytes and file count, two concurrent executions, digest-pinned images, no container network, read-only source mount, isolated writable output mount, non-root container UID, resource limits, bounded logs and bounded returned artifacts.

The HTTPS service is a standalone execution endpoint. The existing PostgreSQL scan queue still uses the passive HTTP executor; do not interpret the worker service as proof that arbitrary project source is already fetched, queued, or scanned. The project-source checkout/upload and policy-approved dispatch integration remains a separate release gate.

## Real Docker integration test

With Docker available and an immutable image already loaded locally:

```bash
ZYRON_RUN_DOCKER_INTEGRATION=1 \
ZYRON_SANDBOX_TEST_IMAGE='registry.example/scanner@sha256:<64-hex-digest>' \
uv run --frozen pytest -q tests/integration/test_sandbox_docker.py
```

The standard CI suite intentionally does not mount a Docker socket or run hostile containers.


## Image admission, replay protection and crash cleanup

The worker accepts only exact digest references listed in ZYRON_SANDBOX_ALLOWED_IMAGES (one reference per line). Each digest must also have a detached Ed25519 signature in the JSON map at /run/zyron-trust/image-signatures.json; signatures cover the exact ASCII image reference and are verified against the PEM public key at /run/zyron-trust/image-signing-ed25519.pub. Keep the trust directory read-only and distribute the signing private key only through the trusted build/release system.

A SQLite WAL ledger on the persistent sandbox_job_state volume records job IDs before execution and rejects duplicate active/completed submissions. A crashed in-flight job remains unavailable until its one-hour lease expires; it can then be retried. Every runtime container has the com.zyron.managed=true ownership label. Worker startup removes only containers carrying that exact label, so unrelated host containers are not selected. This cleanup assumes the dedicated worker host is exclusively assigned to this sandbox service.
