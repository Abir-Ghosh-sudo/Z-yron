"""Safe, non-generative health probes for configured model providers.

The probes only request provider model/catalog endpoints. They never submit prompts,
create jobs, or include credentials in URLs or returned payloads.
"""
from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass
from typing import Literal

import httpx
from fastapi import APIRouter

router = APIRouter(prefix="/api/v1/providers", tags=["providers"])

HealthStatus = Literal["healthy", "degraded", "unhealthy", "not_configured"]


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    key_env: str
    base_url_env: str
    default_base_url: str
    probe_path: str = "/models"
    account_env: str | None = None
    auth_header: str = "Authorization"


PROVIDERS: tuple[ProviderSpec, ...] = (
    ProviderSpec("openrouter", "OPENROUTER_API_KEY", "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
    ProviderSpec("google_gemini", "GOOGLE_AI_API_KEY", "GOOGLE_AI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta", "/models", auth_header="x-goog-api-key"),
    ProviderSpec("groq", "GROQ_API_KEY", "GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
    ProviderSpec("cloudflare_workers_ai", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_WORKERS_AI_BASE_URL", "", "/ai/models", account_env="CLOUDFLARE_ACCOUNT_ID"),
    ProviderSpec("nvidia_nim", "NVIDIA_NIM_API_KEY", "NVIDIA_NIM_BASE_URL", "https://integrate.api.nvidia.com/v1"),
    ProviderSpec("mistral", "MISTRAL_API_KEY", "MISTRAL_BASE_URL", "https://api.mistral.ai/v1"),
    ProviderSpec("sambanova", "SAMBANOVA_API_KEY", "SAMBANOVA_BASE_URL", "https://api.sambanova.ai/v1"),
    ProviderSpec("huggingface", "HF_TOKEN", "HF_BASE_URL", "https://router.huggingface.co/v1"),
    ProviderSpec("cohere", "COHERE_API_KEY", "COHERE_BASE_URL", "https://api.cohere.com/v2"),
    ProviderSpec("zai", "ZAI_API_KEY", "ZAI_BASE_URL", "https://api.z.ai/api/paas/v4"),
    ProviderSpec("novita", "NOVITA_API_KEY", "NOVITA_BASE_URL", "https://api.novita.ai/v3/openai"),
)


def _headers(spec: ProviderSpec, token: str) -> dict[str, str]:
    if spec.auth_header == "x-goog-api-key":
        return {"x-goog-api-key": token, "Accept": "application/json"}
    if spec.name == "cloudflare_workers_ai":
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def _probe_url(spec: ProviderSpec, base_url: str) -> str:
    if spec.name == "cloudflare_workers_ai":
        account_id = os.getenv(spec.account_env or "", "").strip()
        if not account_id:
            return ""
        return f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/models"
    return f"{base_url.rstrip('/')}{spec.probe_path}"


async def _check_provider(client: httpx.AsyncClient, spec: ProviderSpec) -> dict[str, object]:
    token = os.getenv(spec.key_env, "").strip()
    base_url = os.getenv(spec.base_url_env, spec.default_base_url).strip() or spec.default_base_url
    if not token or (spec.name == "cloudflare_workers_ai" and not os.getenv(spec.account_env or "", "").strip()):
        return {"provider": spec.name, "status": "not_configured", "latency_ms": None}

    url = _probe_url(spec, base_url)
    if not url:
        return {"provider": spec.name, "status": "not_configured", "latency_ms": None}

    started = time.perf_counter()
    try:
        response = await client.get(url, headers=_headers(spec, token))
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        if response.status_code == 429:
            status: HealthStatus = "degraded"
        elif response.status_code in (401, 403):
            status = "unhealthy"
        elif 200 <= response.status_code < 300:
            status = "healthy"
        else:
            status = "unhealthy"
        return {
            "provider": spec.name,
            "status": status,
            "latency_ms": latency_ms,
            "http_status": response.status_code,
        }
    except (httpx.TimeoutException, httpx.ConnectError):
        return {"provider": spec.name, "status": "unhealthy", "latency_ms": None, "reason": "unreachable"}
    except httpx.HTTPError:
        return {"provider": spec.name, "status": "unhealthy", "latency_ms": None, "reason": "request_error"}


@router.get("/health", summary="Check configured model provider availability")
async def provider_health() -> dict[str, object]:
    """Return sanitized provider status; never return keys, URLs, or response bodies."""
    timeout = httpx.Timeout(8.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        checks = await asyncio.gather(*(_check_provider(client, spec) for spec in PROVIDERS))
    configured = [item for item in checks if item["status"] != "not_configured"]
    healthy = sum(item["status"] == "healthy" for item in configured)
    degraded = sum(item["status"] == "degraded" for item in configured)
    unhealthy = sum(item["status"] == "unhealthy" for item in configured)
    overall = "not_configured" if not configured else (
        "healthy" if unhealthy == 0 and degraded == 0 else
        "degraded" if healthy > 0 else "unhealthy"
    )
    return {
        "status": overall,
        "summary": {
            "configured": len(configured),
            "healthy": healthy,
            "degraded": degraded,
            "unhealthy": unhealthy,
            "not_configured": len(checks) - len(configured),
        },
        "providers": checks,
    }
