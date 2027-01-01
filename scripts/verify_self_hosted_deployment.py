"""Verify a live self-hosted Docker Compose deployment and feed freshness."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import httpx


REQUIRED_SERVICES = {
    "api", "postgres", "redis", "worker", "rag-worker",
    "vuln-intel-worker", "evidence-verifier",
}
REQUIRED_FEEDS = {"nvd", "cisa_kev", "ghsa"}


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    base_url = os.getenv("ZYRON_API_URL", "").rstrip("/")
    token = os.getenv("ZYRON_DEPLOY_VERIFY_TOKEN", "")
    if not base_url.startswith("https://") and not base_url.startswith("http://127.0.0.1"):
        fail("Set ZYRON_API_URL to HTTPS (or loopback for local verification).")
    if not token:
        fail("Set ZYRON_DEPLOY_VERIFY_TOKEN to a knowledge-read bearer token.")

    subprocess.run(["docker", "compose", "config", "--quiet"], check=True)
    raw = subprocess.check_output(
        ["docker", "compose", "ps", "--format", "json"], text=True,
    )
    containers = []
    for line in raw.splitlines():
        if line.strip():
            try:
                containers.append(json.loads(line))
            except json.JSONDecodeError:
                fail("Docker Compose returned malformed service status.")
    by_service = {item.get("Service"): item for item in containers}
    missing = REQUIRED_SERVICES - set(by_service)
    if missing:
        fail(f"Required services are missing: {', '.join(sorted(missing))}")
    for name in sorted(REQUIRED_SERVICES):
        item = by_service[name]
        state = str(item.get("State", "")).casefold()
        health = str(item.get("Health", "")).casefold()
        if state != "running":
            fail(f"Service {name} is not running (state={state or 'unknown'}).")
        if health and health != "healthy":
            fail(f"Service {name} is not healthy (health={health}).")

    headers = {"Authorization": f"Bearer {token}"}
    try:
        with httpx.Client(timeout=httpx.Timeout(15, connect=5), follow_redirects=False) as client:
            health = client.get(f"{base_url}/health")
            health.raise_for_status()
            freshness = client.get(
                f"{base_url}/api/v1/vulnerability-intelligence/freshness",
                headers=headers,
            )
            freshness.raise_for_status()
            payload = freshness.json()
    except (httpx.HTTPError, ValueError) as exc:
        fail(f"API or freshness verification failed ({type(exc).__name__}).")

    feed_payload = payload.get("feeds", {})
    feeds = feed_payload.get("feeds", []) if isinstance(feed_payload, dict) else []
    by_source = {
        str(item.get("source")): item for item in feeds if isinstance(item, dict)
    }
    for source in sorted(REQUIRED_FEEDS):
        item = by_source.get(source)
        if not item:
            fail(f"Required feed {source} has never reported a sync result.")
        if item.get("status") != "fresh":
            fail(f"Feed {source} is not fresh (status={item.get('status')}).")
    print("PASS: Compose services, API health and NVD/CISA KEV/GHSA feed freshness verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
