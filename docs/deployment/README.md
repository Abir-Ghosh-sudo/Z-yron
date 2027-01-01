# Deployment

Development: Docker Compose for API, PostgreSQL and Redis. Native development uses uv and Node.js. Production deployment guidance will add TLS, managed secrets, network segmentation, backups, monitoring, worker isolation and hardened container profiles. Do not expose the sandbox daemon or database publicly.


## Production feed verification

After deployment and the first successful feed sync, run the server-side verifier:

    ZYRON_API_URL=https://your-domain.example ZYRON_DEPLOY_VERIFY_TOKEN="$ZYRON_READ_ONLY_TOKEN" python scripts/verify_self_hosted_deployment.py

The token must belong to an account with knowledge-read permission. The script
checks Compose service health, the public API health endpoint and the NVD, CISA
KEV and GHSA feed freshness endpoint. It exits non-zero if a required feed is
missing, stale, never synchronized or reports clock skew. It never prints tokens.
