# Isolated Sandbox Worker

The isolated execution service runs as a separate process on a dedicated worker host:

```bash
docker compose --profile sandbox up --build sandbox-worker
```

## Security boundary

- The API service does **not** receive the Docker socket. The socket is mounted only into this worker container for local development.
- The worker HTTPS listener requires a client certificate signed by the configured client CA (mTLS); TLS 1.2 is the minimum.
- Configure `ZYRON_SANDBOX_TLS_DIR` with `server.crt`, `server.key`, and `client-ca.crt`. Keep private keys out of Git and restrict file permissions.
- The worker accepts bounded, checksummed gzip-tar workspaces; rejects absolute/traversal paths, links and special files; limits entry count and expanded bytes; extracts without `tarfile.extract`.
- The sandbox mounts source at `/workspace` read-only and a separate `/output` directory writable. Containers have no network, no capabilities, a read-only root filesystem, a non-root UID, resource limits, no-new-privileges and a pinned image digest.
- Worker concurrency is capped. Logs and artifacts are bounded and returned over the same mTLS channel.

## Production deployment

The Compose socket mount is for isolated local development only. **Do not deploy this worker beside production databases or API services on a shared host.** Use a dedicated, disposable VM or worker pool with its own Docker daemon, no production credentials, no host application mounts, strict egress controls, and a firewall allowing only the API-to-worker mTLS path. The daemon must be local to the worker host because Docker bind-mount paths are resolved on the daemon host. Do not expose an unauthenticated Docker TCP endpoint.

Set the API client variables `ZYRON_SANDBOX_WORKER_URL`, `ZYRON_SANDBOX_CA`, `ZYRON_SANDBOX_CLIENT_CERT`, and `ZYRON_SANDBOX_CLIENT_KEY` to call `execute_remote_sandbox`. Mount the client private key read-only into the API only when enabling this integration. The remote client helper is intentionally fail-closed when mTLS settings are absent.

The worker service is an execution boundary and is not yet the default scan executor: current queued assessments continue to run the existing scope-bound passive HTTP check. Source checkout/upload policy and scan orchestration must explicitly create a sandbox job before untrusted source analysis can run.
