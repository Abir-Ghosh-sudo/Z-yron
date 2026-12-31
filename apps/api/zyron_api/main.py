"""FastAPI application assembly and process lifecycle."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from uuid import uuid4

import psycopg
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from redis.exceptions import RedisError

from zyron_api.agents.registry import list_agent_profiles
from zyron_api.ai_security.router import router as ai_security_router
from zyron_api.agents.router import router as agent_hub_router
from zyron_api.agents.runtime_router import router as agent_runtime_router
from zyron_api.agents.mcp_server import router as mcp_router
from zyron_api.agents.workflows_router import router as agent_workflows_router
from zyron_api.auth.router import router as auth_router
from zyron_api.config import validate_runtime_configuration
from zyron_api.findings.router import router as findings_router
from zyron_api.persistence.db_pool import close_pool, open_pool
from zyron_api.persistence.postgres import DatabaseNotConfigured, check_database
from zyron_api.projects.router import router as projects_router
from zyron_api.rag.router import router as rag_router
from zyron_api.vuln_intel.router import router as vuln_intel_router
from zyron_api.providers.health import router as provider_health_router
from zyron_api.scans.evidence_router import router as scan_evidence_router
from zyron_api.scans.advanced_router import router as advanced_assessment_router
from zyron_api.scans.router import router as scans_router
from zyron_api.scans.source_analysis_router import router as scan_source_analysis_router
from zyron_api.scans.dependency_analysis_router import router as scan_dependency_analysis_router
from zyron_api.scans.recon_router import router as recon_router
from zyron_api.scans.browser_router import router as browser_router
from zyron_api.scopes.router import router as scopes_router
from zyron_api.security_testing.router import router as security_testing_router


async def check_redis() -> bool:
    """Return whether Redis accepts a bounded readiness probe."""
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return False
    client = Redis.from_url(
        redis_url,
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=15,
    )
    try:
        return bool(await client.ping())
    except (RedisError, OSError, ValueError):
        return False
    finally:
        try:
            await client.aclose()
        except RedisError:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Open shared database connections before serving requests and close on shutdown."""
    validate_runtime_configuration()
    await open_pool()
    try:
        yield
    finally:
        await close_pool()


app = FastAPI(
    lifespan=lifespan,
    title="Z-yron API",
    version="0.1.0",
    description="Policy-governed security assessment API.",
)


@app.exception_handler(DatabaseNotConfigured)
async def database_not_configured(_request: Request, _exc: DatabaseNotConfigured):
    """Return a stable service-unavailable response without exposing configuration."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database service is not configured"},
    )


@app.exception_handler(psycopg.Error)
async def database_error(_request: Request, _exc: psycopg.Error):
    """Normalize database outages and constraint failures at the API boundary."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database service is temporarily unavailable"},
    )


@app.exception_handler(RedisError)
async def redis_error(_request: Request, _exc: RedisError):
    """Normalize Redis outages without leaking connection details."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Rate-limit or queue service is temporarily unavailable"},
    )


cors_origins = [
    origin.strip()
    for origin in os.getenv(
        "ZYRON_CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Agent-Token", "X-Request-ID", "MCP-Protocol-Version", "Accept"],
)


@app.middleware("http")
async def security_response_headers(request: Request, call_next):
    """Attach non-cacheable API and browser-hardening headers to every response."""
    response = await call_next(request)
    response.headers["X-Request-ID"] = str(uuid4())
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    if request.url.path.startswith("/api/") or request.url.path in {"/health", "/ready"}:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


app.include_router(provider_health_router)
app.include_router(auth_router)
app.include_router(scopes_router)
app.include_router(scans_router)
app.include_router(scan_source_analysis_router)
app.include_router(scan_dependency_analysis_router)
app.include_router(recon_router)
app.include_router(browser_router)
app.include_router(scan_evidence_router)
app.include_router(advanced_assessment_router)
app.include_router(agent_hub_router)
app.include_router(agent_runtime_router)
app.include_router(mcp_router)
app.include_router(agent_workflows_router)
app.include_router(projects_router)
app.include_router(security_testing_router)
app.include_router(ai_security_router)
app.include_router(findings_router)
app.include_router(rag_router)
app.include_router(vuln_intel_router)


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    """Liveness probe: process is responsive; dependencies are checked by /ready."""
    return {"status": "ok", "service": "zyron-api"}


@app.get("/api/v1", tags=["system"])
async def api_root() -> dict[str, str]:
    return {"service": "Z-yron", "api_version": "v1", "status": "foundation"}


@app.get("/api/v1/agents", tags=["agents"])
async def agents() -> dict[str, object]:
    profiles = list_agent_profiles()
    return {
        "count": len(profiles),
        "agents": profiles,
        "safety_note": "Agent metadata does not grant authorization or permit execution.",
    }


@app.get("/ready", tags=["system"])
async def readiness() -> dict[str, str]:
    """Report ready only when both mandatory stateful dependencies are reachable."""
    database_ok, redis_ok = await asyncio.gather(check_database(), check_redis())
    if not database_ok or not redis_ok:
        unavailable = [
            dependency
            for dependency, available in (("PostgreSQL", database_ok), ("Redis", redis_ok))
            if not available
        ]
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Required dependencies unavailable: {', '.join(unavailable)}",
        )
    return {"status": "ready", "database": "ok", "redis": "ok"}
