# Z-yron

**Autonomous, policy-governed security assessment platform.**

Z-yron is an open-source platform for authorized security testing, combining specialist agents, deterministic scope enforcement, isolated tool execution, evidence validation and actionable reporting.

> Use only against systems you own or are explicitly authorized to assess. Z-yron is designed to enforce declared scope and human approval gates; it is not a tool for unauthorized access.

## Project status

**Active development — not production-ready.** The repository contains working foundations for authentication/RBAC, project and scope management, scan orchestration, RAG, Agent Hub and evidence handling, but these capabilities are not all connected into a complete production assessment lifecycle.

The currently operational scanner path is passive HTTP metadata inspection. Advanced evidence endpoints accept observations; they do not generate exploit traffic. Active DAST, default sandbox dispatch for scanner execution, authenticated independent collector signatures and full controlled-staging end-to-end verification remain incomplete. See the [runtime architecture status](docs/architecture/README.md) and [Phase 1 repository audit](docs/architecture/phase-01-repository-cleanup.md).

## Architecture

- **Architecture style:** modular monolith with explicit API, worker and isolated sandbox process boundaries.
- **Web:** Next.js + TypeScript.
- **API:** Python + FastAPI + Pydantic.
- **Persistence:** PostgreSQL as durable source of truth; Redis for ephemeral coordination/cache.
- **Orchestration:** shared application services and typed contracts; transport adapters must not duplicate domain rules.
- **Execution:** worker-supervised jobs; untrusted tools are intended to run in isolated Docker/Podman sandboxes with bounded network access.
- **Agents and models:** optional BYOAI integrations; agent/model output is untrusted and never authorizes scope or policy decisions.

The [architecture index](docs/architecture/README.md) documents module boundaries, trust boundaries, queue contracts, worker execution, and the current implementation status.

## Safety model

1. Register a target and explicit authorization.
2. Freeze an immutable scope snapshot before a scan.
3. Enforce scope, tool permissions and rate limits in deterministic policy code — never delegate authorization to an LLM.
4. Require human approval for sensitive or disruptive actions.
5. Run untrusted tools in isolated sandboxes before claiming isolated execution.
6. Validate evidence before reporting; distinguish confirmed findings from hypotheses.
7. Never silently fall back to paid model APIs. Pause or queue when configured free quotas are exhausted.

## Quick start

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), Docker Compose, Node.js 20+ (web UI).

```bash
cp .env.example .env
# Generate local verifier secrets (never commit the generated ./secrets files).
python scripts/provision_evidence_verifier_secrets.py
# Set ZYRON_SECRET_KEY to at least 32 random bytes and POSTGRES_PASSWORD to a URL-safe random value.
docker compose up --build
```

Compose starts PostgreSQL and Redis, runs the checksum-verified SQL migrations, starts the API, the RAG ingestion worker, the scan/outbox worker, and a dedicated vulnerability-intelligence/CWE synchronization worker by default. Semantic embeddings are optional; enable the `local-ai` profile and pull `nomic-embed-text` separately as described in the RAG guide. Uploaded knowledge documents are parsed and indexed asynchronously; the API returns a job ID that can be polled at `/api/v1/knowledge/jobs/{job_id}`. The current scan worker path supports the operational passive HTTP metadata adapter; it must not be interpreted as full DAST. The isolated sandbox worker is deliberately opt-in and requires its dedicated mTLS certificates; enable it with `docker compose --profile sandbox up --build` only after configuring `ZYRON_SANDBOX_TLS_DIR`. Use a URL-safe database password (for example, a randomly generated hexadecimal value) so the Compose-generated connection URI is parsed correctly.

The API liveness endpoint is `http://localhost:8000/health`; dependency readiness is reported by `http://localhost:8000/ready`. The web application is under `apps/web`.

For local Python development:

```bash
uv sync --extra dev
uv run uvicorn zyron_api.main:app --reload --app-dir apps/api
uv run pytest
```

## Vulnerability intelligence

The API includes a source-provenanced vulnerability knowledge base with NVD CVE and CISA KEV scheduled ingestion, OSV package queries, weekly MITRE CWE catalog refresh, affected-version matching, remediation graph edges and feed freshness reporting. See the [vulnerability intelligence guide](docs/architecture/vulnerability-intelligence.md) for API routes, operational setup and known matching limitations. Apply the forward-only SQL migrations before starting API and worker processes.

### Vulnerability intelligence API

- `GET /api/v1/vulnerability-intelligence/advisories` — search ingested CVE/advisory records.
- `GET /api/v1/vulnerability-intelligence/weaknesses` — search the MITRE CWE catalog.
- `POST /api/v1/vulnerability-intelligence/packages/query` — query and persist OSV package advisories (requires knowledge-write permission).
- `POST /api/v1/vulnerability-intelligence/finding-context` — retrieve advisory, CWE and remediation context for a finding.
- `GET /api/v1/vulnerability-intelligence/freshness` — inspect NVD, CISA KEV, OSV and CWE freshness.

## Model providers

Configure only the providers you intend to use. API keys are optional and remain server-side. Free-tier availability, model IDs, rate limits and terms change; verify each provider's current official documentation before enabling it. No provider is enabled merely by adding a placeholder to `.env.example`.

Initial adapter targets: OpenRouter, Google AI Studio, Groq, Cloudflare Workers AI and NVIDIA NIM. Additional providers can be added through the model gateway.

## Documentation

- [Architecture](docs/architecture/README.md)
- [Vulnerability intelligence and RAG](docs/architecture/vulnerability-intelligence.md)
- [Phase 1 repository cleanup and PR merge order](docs/architecture/phase-01-repository-cleanup.md)
- [Agents](docs/agents/README.md)
- [Model gateway](docs/models/README.md)
- [Security policy](docs/security/README.md)
- [Deployment](docs/deployment/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).


### Optional local cross-encoder reranking

For higher-quality local RAG ranking, place an operator-downloaded, trusted
Sentence-Transformers CrossEncoder model in `models/rag-cross-encoder/` on the
server. The directory must contain its model/tokenizer files; Z-yron never
downloads model weights. Then start the optional local AI profile:

```bash
docker compose --profile local-ai up -d --build rag-reranker ollama
```

The reranker runs CPU-only with a 4 GiB memory and 2 CPU quota. If the model is
missing or unavailable, retrieval transparently keeps its deterministic hybrid/
lexical ranking. Do not mount untrusted model repositories.


### CLI and external MCP bridge

Install the independently packaged local bridge with pip install -e apps/cli.
The bridge supports local BYO provider CLIs and explicitly configured MCP
Streamable HTTP servers. External MCP tools are checked against their advertised
JSON Schema; destructive or non-read-only tools require an explicit local opt-in.
The Z-yron API still enforces user ownership, scope snapshots, server RBAC and
task approval. See apps/cli/README.md for discovery and connection commands.


### Self-hosted deployment verification

After running Docker Compose on your own host, use
scripts/verify_self_hosted_deployment.py to check container health and the NVD,
CISA KEV and GHSA feed freshness. It requires a knowledge-read token and never
prints the token.


### Deploy on your own Docker host

Run bash scripts/deploy_self_hosted.sh after configuring .env and provisioning
the verifier secret files. The script does not wipe persistent volumes. Use
scripts/verify_self_hosted_deployment.py after feeds have completed their first
sync to verify NVD, CISA KEV and GHSA freshness.
