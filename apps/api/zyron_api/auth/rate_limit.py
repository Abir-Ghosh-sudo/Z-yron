"""Redis-backed rate limiting for authentication routes."""
from __future__ import annotations

import hashlib
import os

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis
from redis.exceptions import RedisError

WINDOW_SECONDS = 60


def _client_key(request: Request) -> str:
    # Do not trust X-Forwarded-For here; configure trusted proxy handling at the edge.
    host = request.client.host if request.client else "unknown"
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()
    return f"zyron:auth-rate:{digest}"


async def enforce_auth_rate_limit(request: Request, *, limit: int = 10) -> None:
    """Allow a bounded number of auth requests per client IP in a rolling minute.

    The counter is shared through Redis across API workers. Missing Redis configuration
    or Redis failure is fail-closed for auth endpoints.
    """
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication rate limiter is unavailable",
        )

    client = Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
    try:
        key = _client_key(request)
        async with client.pipeline(transaction=True) as pipe:
            pipe.incr(key)
            pipe.expire(key, WINDOW_SECONDS)
            results = await pipe.execute()
        count = int(results[0])
        if count > limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication requests; retry in one minute",
                headers={"Retry-After": str(WINDOW_SECONDS)},
            )
    except RedisError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication rate limiter is unavailable",
        ) from None
    finally:
        await client.aclose()
