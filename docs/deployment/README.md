# Deployment

Development: Docker Compose for API, PostgreSQL and Redis. Native development uses uv and Node.js. Production deployment guidance will add TLS, managed secrets, network segmentation, backups, monitoring, worker isolation and hardened container profiles. Do not expose the sandbox daemon or database publicly.


## Production feed verification

After deployment and the first successful feed sync, run the server-side verifier:

    ZYRON_API_URL=https://your-domain.example ZYRON_DEPLOY_VERIFY_TOKEN="$ZYRON_READ_ONLY_TOKEN" python scripts/verify_self_hosted_deployment.py

The token must belong to an account with knowledge-read permission. The script
checks Compose service health, the public API health endpoint and the NVD, CISA
KEV and GHSA feed freshness endpoint. It exits non-zero if a required feed is
missing, stale, never synchronized or reports clock skew. It never prints tokens.


## One-command self-hosted deployment

On the deployment host, clone the repository, prepare the server-side .env and
secret files once, then run:

    git clone https://github.com/Abir-Ghosh-sudo/Z-yron.git
    cd Z-yron
    cp .env.example .env
    python scripts/provision_evidence_verifier_secrets.py
    # Set the required values in .env without sharing secrets in chat.
    bash scripts/deploy_self_hosted.sh

The deploy script only fast-forwards main, validates Compose configuration,
builds/recreates services, waits for API health and prints service status. It
does not delete volumes or reset the database. After first feed synchronization,
run the freshness verifier with a knowledge-read token as described below.

The base stack is resource-capped. Optional local AI services are separately
capped at 4 GiB each by default; adjust ZYRON_OLLAMA_* and
ZYRON_RERANKER_* limits in .env to match host capacity. Plan for at least 12 GiB
RAM for the full base stack and 20+ GiB when enabling both local Ollama and the
cross-encoder, subject to model size and concurrent workload.
