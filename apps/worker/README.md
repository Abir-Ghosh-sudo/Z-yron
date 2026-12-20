# Worker

The production worker entry point is `python -m zyron_api.worker_main`. It is included in the API image and uses the same PostgreSQL lease queue as the API.

For local Docker Compose, start it explicitly with:

```bash
docker compose --profile worker up --build
```

The worker currently runs only the scope-bound passive HTTP response-header check. It sends bounded `HEAD /` requests to authorized origins, pins connections to validated public IP addresses, does not follow redirects, and records evidence. It does not run exploit payloads or the other catalogue techniques.

Do not expose worker containers to untrusted job producers. Keep the worker profile disabled unless you intentionally want authorized passive assessments to send outbound requests.
