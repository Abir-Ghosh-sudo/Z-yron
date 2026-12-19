# Deployment topology

## Target runtime
1. API process: FastAPI control plane; identity, ownership, request and policy preconditions.
2. Worker process: claims approved jobs and supervises registered adapters.
3. Sandbox runtime: per-job process, filesystem and network isolation.
4. PostgreSQL: durable records and transaction boundary.
5. Redis: queue transport and short-lived coordination.
6. Web application: optional operator dashboard.
7. MCP server: adapter over shared application services.

The API never executes untrusted scanner binaries in its own process. Workers do not receive database superuser credentials. Sandboxes do not receive signing keys, provider credentials or broad host mounts.

## Network zones
Public ingress terminates TLS. Control-plane services reach PostgreSQL and Redis privately. Workers receive only required queue/result channels. Sandboxes have deny-by-default egress; policy grants exact destinations and ports per job. Management interfaces are not exposed on the assessment network.

API health does not imply worker health. Redis outage pauses dispatch; PostgreSQL outage prevents state-changing operations. Local and cloud deployments share trust boundaries; local mode is not a security bypass.
