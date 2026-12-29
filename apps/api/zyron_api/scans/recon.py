"""Bounded reconnaissance for explicitly authorized assessment scopes.

Only public DNS answers are retained. HTTP probes reuse the pinned-address,
header-only transport from safe_http_dast; no response bodies or redirects are read.
Port discovery is deliberately limited to the port already authorized by the origin.
"""
from __future__ import annotations

import asyncio
import socket
from collections.abc import Iterable
from urllib.parse import urlsplit

from zyron_api.policy.network import validate_resolved_addresses
from zyron_api.policy.scope import ScopeSnapshot, enforce_scope
from zyron_api.scans.safe_http_dast import _request_headers

SUBDOMAIN_LABELS = (
    "www", "api", "app", "dev", "staging", "test", "admin", "portal",
    "docs", "status", "cdn", "assets", "mail", "vpn",
)
DISCOVERY_PATHS = (
    "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json",
    "/.well-known/security.txt",
)


async def _resolve(host: str) -> tuple[str, ...]:
    loop = asyncio.get_running_loop()
    records = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = validate_resolved_addresses(item[4][0] for item in records)
    return tuple(sorted({str(item) for item in addresses}))


async def _resolve_optional(host: str) -> tuple[str, ...]:
    try:
        return await _resolve(host)
    except (OSError, ValueError, socket.gaierror):
        return ()


async def _ptr(address: str) -> str | None:
    try:
        result = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, socket.gethostbyaddr, address),
            timeout=2.0,
        )
        return result[0][:253]
    except (OSError, asyncio.TimeoutError):
        return None


async def run_recon(origin: str, *, scope_snapshot: ScopeSnapshot) -> dict[str, object]:
    """Collect DNS, authorized-host, service, HTTP technology and endpoint metadata."""
    enforce_scope(origin, scope_snapshot)
    parsed = urlsplit(origin)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Authorized origin has no hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    addresses = await _resolve(hostname)
    reverse_names = await asyncio.gather(*(_ptr(address) for address in addresses))
    dns = {
        "hostname": hostname,
        "a_aaaa": list(addresses),
        "ptr": sorted({name for name in reverse_names if name}),
        "record_types_supported": ["A", "AAAA", "PTR"],
        "record_types_not_queried": ["CNAME", "MX", "NS", "TXT", "SOA"],
    }

    subdomains: list[dict[str, object]] = []
    target = next(item for item in scope_snapshot.targets if item.origin == origin)
    if target.allow_subdomains:
        async def check_label(label: str) -> dict[str, object] | None:
            candidate = f"{label}.{hostname}"
            found = await _resolve_optional(candidate)
            return {"hostname": candidate, "addresses": list(found)} if found else None

        candidates = await asyncio.gather(*(check_label(label) for label in SUBDOMAIN_LABELS))
        subdomains = [item for item in candidates if item is not None]

    # A TCP connect is attempted only on the exact port encoded in the approved origin.
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host=addresses[0], port=port), timeout=2.0,
        )
        writer.close()
        await writer.wait_closed()
        port_state = "open"
    except (OSError, asyncio.TimeoutError):
        port_state = "closed_or_filtered"

    technology: dict[str, object] = {
        "http_server": None, "powered_by": None, "content_type": None,
        "tls": parsed.scheme == "https",
    }
    endpoints: list[dict[str, object]] = []
    for path in DISCOVERY_PATHS:
        try:
            status, headers, resolved = await _request_headers(
                origin, method="GET", path=path,
            )
        except (OSError, ValueError, asyncio.TimeoutError):
            continue
        if path == "/":
            continue
        if technology["http_server"] is None:
            technology["http_server"] = headers.get("server")
            technology["powered_by"] = headers.get("x-powered-by")
            technology["content_type"] = headers.get("content-type")
        if status not in {404, 410}:
            endpoints.append({
                "path": path, "http_status": status,
                "content_type": headers.get("content-type"),
                "resolved_address": resolved,
            })

    assets = [{"id": f"host:{hostname}", "type": "hostname", "value": hostname}]
    assets.extend(
        {"id": f"ip:{address}", "type": "ip", "value": address}
        for address in addresses
    )
    assets.extend(
        {"id": f"host:{item['hostname']}", "type": "subdomain", "value": item["hostname"]}
        for item in subdomains
    )
    edges = [
        {"source": f"host:{hostname}", "relation": "resolves_to", "target": f"ip:{address}"}
        for address in addresses
    ]
    edges.extend(
        {"source": f"host:{hostname}", "relation": "has_subdomain", "target": f"host:{item['hostname']}"}
        for item in subdomains
    )

    return {
        "target_origin": origin,
        "authorization_scope": scope_snapshot.snapshot_id,
        "dns": dns,
        "subdomains": subdomains,
        "services": [{"host": hostname, "port": port, "transport": "tcp", "state": port_state}],
        "technology_fingerprint": technology,
        "endpoints": endpoints,
        "asset_graph": {"assets": assets, "relationships": edges},
        "limitations": [
            "Only A/AAAA and PTR DNS records are queried; MX/NS/TXT/CNAME/SOA are not implemented.",
            "Only the explicitly authorized origin port is checked; no port-range scan is performed.",
            "Subdomain candidates are checked only when allow_subdomains is true; this is not exhaustive enumeration.",
            "HTTP discovery reads response headers only and does not follow redirects or submit data.",
        ],
    }
