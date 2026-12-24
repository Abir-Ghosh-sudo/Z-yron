# Z-yron

**Autonomous, policy-governed security assessment platform.**

Z-yron is an open-source platform for authorized security testing, combining specialist agents, deterministic scope enforcement, isolated tool execution, evidence validation and actionable reporting.

> Use only against systems you own or are explicitly authorized to assess. Z-yron is designed to enforce declared scope and human approval gates; it is not a tool for unauthorized access.

## Project status

Early foundation scaffold — not production-ready. Security controls, integrations and agent capabilities are being implemented incrementally.

## Architecture

- **Web:** Next.js + TypeScript
- **API:** Python + FastAPI + Pydantic
- **Orchestration:** LangGraph behind typed internal interfaces
- **Persistence:** PostgreSQL; Redis for queue/cache
- **Model gateway:** provider adapters and capability-based routing
- **Execution:** isolated Docker/Podman workers with network allowlists
- **Security tools:** opt-in adapters for Semgrep, ZAP, Trivy, OSV-Scanner, Gitleaks and Bandit

## Safety model

1. Register a target and explicit authorization.
2. Freeze an immutable scope snapshot before a scan.
3. Enforce scope, tool permissions and rate limits in deterministic policy code — never delegate authorization to an LLM.
4. Require human approval for sensitive or disruptive actions.
5. Run tools in isolated sandboxes and retain auditable execution records.
6. Validate evidence before reporting; distinguish confirmed findings from hypotheses.
7. Never silently fall back to paid model APIs. Pause or queue when configured free quotas are exhausted.

## Quick start

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), Docker Compose, Node.js 20+ (web UI).

```bash
cp .env.example .env
# Set ZYRON_SECRET_KEY to at least 32 random bytes and POSTGRES_PASSWORD to a URL-safe random value.
docker compose up --build
```

Compose starts PostgreSQL and Redis, runs the checksum-verified SQL migrations, starts the API, and starts both the RAG ingestion worker and scan/outbox worker by default. Uploaded knowledge documents are parsed and indexed asynchronously; the API returns a job ID that can be polled at `/api/v1/knowledge/jobs/{job_id}`. Authorized scan jobs are processed by the default worker. The isolated sandbox worker is deliberately opt-in and requires its dedicated mTLS certificates; enable it with `docker compose --profile sandbox up --build` only after configuring `ZYRON_SANDBOX_TLS_DIR`. Use a URL-safe database password (for example, a randomly generated hexadecimal value) so the Compose-generated connection URI is parsed correctly.

The API liveness endpoint is `http://localhost:8000/health`; dependency readiness is reported by `http://localhost:8000/ready`. Docker Compose waits for healthy PostgreSQL and Redis services before starting the API. The web application is scaffolded under `apps/web`.

For local Python development:

```bash
uv sync --extra dev
uv run uvicorn zyron_api.main:app --reload --app-dir apps/api
uv run pytest
```

## Model providers

Configure only the providers you intend to use. API keys are optional and remain server-side. Free-tier availability, model IDs, rate limits and terms change; verify each provider's current official documentation before enabling it. No provider is enabled merely by adding a placeholder to `.env.example`.

Initial adapter targets: OpenRouter, Google AI Studio, Groq, Cloudflare Workers AI and NVIDIA NIM. Additional providers can be added through the model gateway.

## Documentation

- [Architecture](docs/architecture/README.md)
- [Agents](docs/agents/README.md)
- [Model gateway](docs/models/README.md)
- [Security policy](docs/security/README.md)
- [Deployment](docs/deployment/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
