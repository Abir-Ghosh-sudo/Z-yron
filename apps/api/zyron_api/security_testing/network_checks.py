"""Passive DNS and TLS posture checks for a single explicitly authorized origin."""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit
from typing import Any

from zyron_api.policy.network import validate_resolved_addresses
from zyron_api.policy.scope import ScopeError, ScopeSnapshot, enforce_scope


async def inspect_authorized_transport(origin: str, snapshot: ScopeSnapshot) -> dict[str, Any]:
    """Inspect DNS answers and verified TLS metadata; send no HTTP request or payload."""
    enforce_scope(origin, snapshot)
    parsed = urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ScopeError("Transport inspection requires an authorized HTTPS origin")
    hostname = parsed.hostname
    port = parsed.port or 443
    loop = asyncio.get_running_loop()
    answers = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    addresses = validate_resolved_addresses(item[4][0] for item in answers)
    pinned: IPv4Address | IPv6Address = addresses[0]
    context = ssl.create_default_context()
    async with asyncio.timeout(8):
        reader, writer = await asyncio.open_connection(
            host=str(pinned), port=port, ssl=context, server_hostname=hostname,
            limit=1024,
        )
        del reader
        try:
            tls = writer.get_extra_info("ssl_object")
            if tls is None:
                raise ssl.SSLError("TLS handshake did not produce an SSL session")
            certificate = tls.getpeercert()
            not_after = certificate.get("notAfter")
            expiry = None
            days_remaining = None
            if isinstance(not_after, str):
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                days_remaining = int((expiry - datetime.now(UTC)).total_seconds() // 86400)
            cipher = tls.cipher()
            return {
                "target": origin,
                "dns": {"addresses": [str(item) for item in addresses],
                        "address_count": len(addresses), "all_addresses_public": True,
                        "connection_pinned_to": str(pinned)},
                "tls": {"verified": True, "version": tls.version(),
                        "cipher": cipher[0] if cipher else None,
                        "certificate_expires_at": expiry.isoformat() if expiry else None,
                        "certificate_days_remaining": days_remaining,
                        "certificate_expired": days_remaining is not None and days_remaining < 0},
                "subdomain_enumeration": "not_performed",
                "http_requests": 0,
                "limitations": ["This is a single-host DNS/TLS posture check.",
                                "It does not enumerate subdomains or assess cloud account posture."],
            }
        finally:
            writer.close()
            await writer.wait_closed()
