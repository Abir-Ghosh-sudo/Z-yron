"""Scope-bound, non-destructive reconnaissance for authorized assessment origins.

DNS metadata is collected through bounded queries. HTTP probes remain header-only,
do not follow redirects, and use the safe transport which pins validated public IPs.
Subdomain candidates are only attempted when the immutable scope grants that origin
the explicit allow_subdomains privilege. No brute-force wordlists or zone transfers.
"""
from __future__ import annotations

import asyncio
import socket
from typing import Any
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

from zyron_api.policy.network import validate_resolved_addresses
from zyron_api.policy.scope import ScopeSnapshot, enforce_scope
from zyron_api.scans.safe_http_dast import _request_headers

SUBDOMAIN_LABELS = (
    "www", "api", "app", "dev", "development", "staging", "stage", "test",
    "testing", "qa", "uat", "preprod", "admin", "administrator", "portal",
    "dashboard", "console", "auth", "login", "sso", "id", "account",
    "docs", "documentation", "status", "health", "monitor", "metrics",
    "cdn", "static", "assets", "media", "img", "images", "files",
    "download", "uploads", "mail", "smtp", "imap", "webmail", "vpn",
    "remote", "support", "help", "blog", "shop", "store", "m", "mobile",
    "gateway", "api-dev", "api-staging", "internal", "git", "gitlab",
)
DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
DISCOVERY_PATHS = (
    "/", "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json",
    "/swagger.yaml", "/api-docs", "/redoc", "/.well-known/security.txt",
    "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
    "/.well-known/change-password", "/graphql", "/graphiql",
    "/api", "/api/v1", "/health", "/status", "/metrics",
)
MAX_SUBDOMAIN_CANDIDATES = 64
MAX_DNS_RECORDS_PER_TYPE = 32
MAX_DNS_TEXT_LENGTH = 512
MAX_CONCURRENT_PROBES = 8


async def _resolve(host: str) -> tuple[str, ...]:
    """Resolve and validate every A/AAAA answer as globally routable."""
    loop = asyncio.get_running_loop()
    records = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = validate_resolved_addresses(item[4][0] for item in records)
    return tuple(sorted({str(item) for item in addresses}))


async def _resolve_optional(host: str) -> tuple[str, ...]:
    try:
        return await _resolve(host)
    except (OSError, ValueError, socket.gaierror):
        return ()


def _bounded(value: object, limit: int = MAX_DNS_TEXT_LENGTH) -> str:
    return " ".join(str(value).split())[:limit]


async def _query_dns_records(hostname: str) -> dict[str, list[str]]:
    """Query common public DNS record types with strict time and result bounds."""
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.timeout = 1.5
    resolver.lifetime = 2.5

    async def query(record_type: str) -> tuple[str, list[str]]:
        try:
            answer = await resolver.resolve(
                hostname, record_type, lifetime=2.5, raise_on_no_answer=False,
            )
            if answer.rrset is None:
                return record_type, []
            values = [_bounded(item) for item in answer[:MAX_DNS_RECORDS_PER_TYPE]]
            return record_type, values
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, OSError, ValueError):
            return record_type, []

    results = await asyncio.gather(*(query(kind) for kind in DNS_RECORD_TYPES))
    return {kind: values for kind, values in results}


async def _ptr(address: str) -> str | None:
    try:
        result = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(None, socket.gethostbyaddr, address),
            timeout=2.0,
        )
        return _bounded(result[0], 253)
    except (OSError, TimeoutError):
        return None


async def _probe_subdomain(label: str, hostname: str, semaphore: asyncio.Semaphore) -> dict[str, object] | None:
    candidate = f"{label}.{hostname}"
    async with semaphore:
        found = await _resolve_optional(candidate)
    if not found:
        return None
    return {"hostname": candidate, "addresses": list(found), "source": "bounded_candidate_check"}


async def run_recon(origin: str, *, scope_snapshot: ScopeSnapshot) -> dict[str, object]:
    """Collect DNS, permitted subdomains, service, HTTP and asset-graph metadata."""
    enforce_scope(origin, scope_snapshot)
    parsed = urlsplit(origin)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Authorized origin has no hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    addresses = await _resolve(hostname)
    record_data, reverse_names = await asyncio.gather(
        _query_dns_records(hostname),
        asyncio.gather(*(_ptr(address) for address in addresses)),
    )
    # The A/AAAA values returned by the record query are checked independently;
    # reject the entire result if any address is non-public.
    for record_type in ("A", "AAAA"):
        if record_data[record_type]:
            safe = validate_resolved_addresses(record_data[record_type])
            record_data[record_type] = [str(item) for item in safe]
    dns = {
        "hostname": hostname,
        "a_aaaa": list(addresses),
        "records": record_data,
        "ptr": sorted({name for name in reverse_names if name}),
        "record_types_queried": list(DNS_RECORD_TYPES) + ["PTR"],
        "record_types_with_answers": sorted(
            [kind for kind, values in record_data.items() if values]
            + (["PTR"] if any(reverse_names) else [])
        ),
    }

    target = next(item for item in scope_snapshot.targets if item.origin == origin)
    subdomains: list[dict[str, object]] = []
    if target.allow_subdomains:
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_PROBES)
        candidates = await asyncio.gather(*(
            _probe_subdomain(label, hostname, semaphore)
            for label in SUBDOMAIN_LABELS[:MAX_SUBDOMAIN_CANDIDATES]
        ))
        subdomains = [item for item in candidates if item is not None]

    # This is intentionally a single-port service reachability check: scope is an
    # HTTP(S) origin, not a blanket authorization for arbitrary port enumeration.
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host=addresses[0], port=port), timeout=2.0,
        )
        writer.close()
        await writer.wait_closed()
        port_state = "open"
    except (OSError, TimeoutError):
        port_state = "closed_or_filtered"

    technology: dict[str, object] = {
        "http_server": None, "powered_by": None, "content_type": None,
        "tls": parsed.scheme == "https", "http_status": None,
    }
    endpoints: list[dict[str, object]] = []
    for path in DISCOVERY_PATHS:
        try:
            status, headers, resolved = await _request_headers(
                origin, method="GET", path=path,
            )
        except (OSError, ValueError, TimeoutError):
            continue
        if path == "/":
            technology.update({
                "http_server": headers.get("server"),
                "powered_by": headers.get("x-powered-by"),
                "content_type": headers.get("content-type"),
                "http_status": status,
            })
        if status not in {404, 410}:
            endpoints.append({
                "path": path, "http_status": status,
                "content_type": headers.get("content-type"),
                "resolved_address": resolved,
                "discovery_method": "safe_header_probe",
            })

    assets: list[dict[str, object]] = [
        {"id": f"host:{hostname}", "type": "hostname", "value": hostname},
    ]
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
        "services": [{
            "host": hostname, "port": port, "transport": "tcp",
            "state": port_state, "scope_basis": "authorized_origin_port",
        }],
        "technology_fingerprint": technology,
        "endpoints": endpoints,
        "asset_graph": {"assets": assets, "relationships": edges},
        "coverage": {
            "dns_record_types": list(DNS_RECORD_TYPES) + ["PTR"],
            "subdomain_candidates_checked": len(SUBDOMAIN_LABELS[:MAX_SUBDOMAIN_CANDIDATES])
                if target.allow_subdomains else 0,
            "subdomain_discovery_exhaustive": False,
            "service_ports_checked": [port],
            "service_discovery_exhaustive": False,
            "http_paths_checked": list(DISCOVERY_PATHS),
            "response_bodies_read": 0,
            "redirects_followed": 0,
        },
        "limitations": [
            "Subdomain discovery uses a bounded candidate set; it is not exhaustive and performs no brute-force wordlist scan or zone transfer.",
            "Only the explicitly authorized origin port is checked; arbitrary port enumeration requires a separate explicit port-range authorization model.",
            "HTTP discovery is header-only; response bodies, robots directives and sitemap contents are not fetched or parsed.",
            "DNS answers are public metadata and do not independently establish ownership or authorization.",
        ],
    }
