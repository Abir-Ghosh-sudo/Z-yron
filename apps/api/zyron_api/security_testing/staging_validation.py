"""Safe active validation against an explicitly provisioned staging proof endpoint.

Only a fixed GET request is sent to a pre-authorized HTTPS origin. The target
must implement the Z-yron staging proof contract and echo a per-request nonce.
No exploit payloads, state-changing methods, redirects, or arbitrary paths exist.
"""
from __future__ import annotations

import os
import secrets
from ipaddress import ip_address
from urllib.parse import urlsplit

import httpx

_MAX_RESPONSE_BYTES = 16_384
_ALLOWED_CHECKS = frozenset({
    "sqli-control", "xss-control", "ssrf-control", "ssti-control",
    "command-injection-control", "authz-control", "session-control",
})


class StagingValidationError(RuntimeError):
    """A staging validation was not safely authorized or did not verify."""


def _origin(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname or parsed.username
        or parsed.password or parsed.query or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise StagingValidationError("Staging origin must be a bare HTTPS origin")
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise StagingValidationError("Staging origin contains an invalid port") from exc
    if host == "localhost" or host.endswith(".localhost"):
        raise StagingValidationError("Loopback staging origins are not allowed")
    try:
        literal = ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not literal.is_global:
        raise StagingValidationError("Private and non-global staging IPs are not allowed")
    return f"https://{host}" + (f":{port}" if port != 443 else "")


def configured_staging_origins() -> frozenset[str]:
    raw = os.getenv("ZYRON_STAGING_ALLOWED_ORIGINS", "")
    values = [_origin(item.strip()) for item in raw.split(",") if item.strip()]
    return frozenset(values)


async def validate_staging_control(
    *,
    origin: str,
    check_id: str,
    authorization_id: str,
    client: httpx.AsyncClient | None = None,
) -> dict[str, object]:
    """Run one non-destructive proof check against an explicitly allowlisted origin."""
    normalized = _origin(origin)
    if normalized not in configured_staging_origins():
        raise StagingValidationError("Staging origin is not explicitly allowlisted")
    if check_id not in _ALLOWED_CHECKS:
        raise StagingValidationError("Unsupported staging proof check")
    if not authorization_id or len(authorization_id) > 128:
        raise StagingValidationError("A bounded staging authorization ID is required")

    nonce = secrets.token_urlsafe(24)
    url = normalized + "/.well-known/zyron-staging-validation"
    headers = {
        "Accept": "application/json",
        "Cache-Control": "no-store",
        "X-Zyron-Validation-Id": check_id,
        "X-Zyron-Authorization-Id": authorization_id,
        "X-Zyron-Nonce": nonce,
    }
    owned_client = client is None
    transport = client or httpx.AsyncClient(
        timeout=httpx.Timeout(5.0, connect=2.0),
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
    )
    try:
        async with transport.stream("GET", url, headers=headers) as response:
            if response.is_redirect:
                raise StagingValidationError("Staging proof endpoint redirects are forbidden")
            if response.status_code != 200:
                raise StagingValidationError(f"Staging proof endpoint returned HTTP {response.status_code}")
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > _MAX_RESPONSE_BYTES:
                    raise StagingValidationError("Staging proof response exceeds size limit")
                chunks.append(chunk)
        try:
            import json
            body = json.loads(b"".join(chunks))
        except (ValueError, UnicodeDecodeError) as exc:
            raise StagingValidationError("Staging proof response is not valid JSON") from exc
        if not isinstance(body, dict):
            raise StagingValidationError("Staging proof response must be an object")
        if body.get("nonce") != nonce or body.get("check_id") != check_id:
            raise StagingValidationError("Staging proof nonce or check identity did not match")
        if body.get("result") != "safe_control_verified":
            raise StagingValidationError("Staging control was not verified")
        return {
            "status": "verified",
            "check_id": check_id,
            "authorization_id": authorization_id,
            "origin": normalized,
            "evidence": {
                "proof_endpoint": "/.well-known/zyron-staging-validation",
                "nonce_verified": True,
                "result": "safe_control_verified",
            },
            "confidence": "staging_proof_only",
        }
    except httpx.TimeoutException as exc:
        raise StagingValidationError("Staging proof request timed out") from exc
    except httpx.TransportError as exc:
        raise StagingValidationError("Staging proof endpoint is unavailable") from exc
    finally:
        if owned_client:
            await transport.aclose()
