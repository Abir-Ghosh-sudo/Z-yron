#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

if [[ "$(git branch --show-current)" != "main" ]]; then
  echo "Refusing deployment: check out main first." >&2
  exit 2
fi
if [[ ! -f .env ]]; then
  echo "Missing .env. Copy .env.example and configure production values first." >&2
  exit 2
fi
if [[ ! -f secrets/evidence-hmac-key || ! -f secrets/evidence-verifier-service-token ]]; then
  echo "Missing verifier secret files. Run scripts/provision_evidence_verifier_secrets.py once." >&2
  exit 2
fi
command -v docker >/dev/null || { echo "Docker is required." >&2; exit 2; }
docker compose version >/dev/null
command -v curl >/dev/null || { echo "curl is required." >&2; exit 2; }

git pull --ff-only origin main
docker compose config --quiet
docker compose up -d --build --remove-orphans

port="\${APP_PORT:-8000}"
ready=0
for _ in $(seq 1 60); do
  if curl --silent --show-error --fail "http://127.0.0.1:\${port}/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" != "1" ]]; then
  echo "API did not become healthy. Inspect: docker compose logs --tail=200 api migrate" >&2
  exit 1
fi

docker compose ps
echo "Deployment is up. Verify feed freshness after the first scheduled sync:"
echo "  ZYRON_API_URL=https://your-domain.example ZYRON_DEPLOY_VERIFY_TOKEN=<knowledge-read-token> python scripts/verify_self_hosted_deployment.py"
