"""Scope-bound, non-destructive reconnaissance for authorized assessment origins.

DNS metadata is collected through bounded queries. HTTP probes remain header-only,
do not follow redirects, and use the safe transport which pins validated public IPs.
Subdomain candidates are only attempted when the immutable scope grants that origin
the explicit allow_subdomains privilege. No brute-force wordlists or zone transfers.
"""
from __future__ import annotations

import asyncio
import secrets
import socket
from ipaddress import ip_address
from pathlib import Path

import httpx
from urllib.parse import urlsplit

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


def _dns_nameservers() -> tuple[str, ...]:
    """Read literal DNS resolver addresses from the container resolver config."""
    try:
        lines = Path("/etc/resolv.conf").read_text(encoding="ascii").splitlines()
    except OSError:
        return ()
    servers: list[str] = []
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            try:
                address = str(ip_address(fields[1]))
            except ValueError:
                continue
            if address not in servers:
                servers.append(address)
    return tuple(servers[:4])


def _encode_dns_name(hostname: str) -> bytes:
    labels = hostname.rstrip(".").encode("idna").decode("ascii").split(".")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError("Invalid DNS label")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError("DNS name exceeds wire-format limit")
    return bytes(encoded)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    consumed: int | None = None
    hops = 0
    while True:
        if cursor >= len(packet):
            raise ValueError("Truncated DNS name")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if consumed is None:
                consumed = cursor + 2
            cursor = pointer
            hops += 1
            if hops > 16:
                raise ValueError("DNS compression pointer loop")
            continue
        if length & 0xC0:
            raise ValueError("Unsupported DNS label encoding")
        cursor += 1
        if length == 0:
            return ".".join(labels) + ("." if labels else ""), consumed or cursor
        if length > 63 or cursor + length > len(packet):
            raise ValueError("Invalid DNS label length")
        labels.append(packet[cursor:cursor + length].decode("ascii", errors="strict"))
        cursor += length


def _decode_dns_rdata(packet: bytes, offset: int, length: int, record_type: str) -> str:
    end = offset + length
    if end > len(packet):
        raise ValueError("Truncated DNS resource record")
    data = packet[offset:end]
    if record_type == "A" and length == 4:
        return str(ip_address(data))
    if record_type == "AAAA" and length == 16:
        return str(ip_address(data))
    if record_type in {"CNAME", "NS"}:
        return _decode_dns_name(packet, offset)[0]
    if record_type == "MX" and length >= 3:
        preference = int.from_bytes(data[:2], "big")
        exchange = _decode_dns_name(packet, offset + 2)[0]
        return f"{preference} {exchange}"
    if record_type == "TXT":
        chunks: list[bytes] = []
        cursor = 0
        while cursor < len(data):
            size = data[cursor]
            cursor += 1
            if cursor + size > len(data):
                raise ValueError("Truncated DNS TXT chunk")
            chunks.append(data[cursor:cursor + size])
            cursor += size
        return b"".join(chunks).decode("utf-8", errors="replace")
    if record_type == "SOA":
        primary, cursor = _decode_dns_name(packet, offset)
        mailbox, cursor = _decode_dns_name(packet, cursor)
        if cursor + 20 > end:
            raise ValueError("Truncated DNS SOA record")
        numbers = [
            int.from_bytes(packet[cursor + index:cursor + index + 4], "big")
            for index in range(0, 20, 4)
        ]
        return f"{primary} {mailbox} " + " ".join(str(number) for number in numbers)
    if record_type == "CAA" and length >= 2:
        tag_length = data[1]
        if 2 + tag_length > length:
            raise ValueError("Invalid DNS CAA tag length")
        tag = data[2:2 + tag_length].decode("ascii", errors="replace")
        value = data[2 + tag_length:].decode("utf-8", errors="replace")
        return f"{data[0]} {tag} {value}"
    return ""


async def _dns_query(hostname: str, record_type: str) -> list[str]:
    """Perform one bounded standard-library DNS UDP query against configured resolvers."""
    type_codes = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15,
                  "TXT": 16, "AAAA": 28, "CAA": 257}
    if record_type not in type_codes:
        raise ValueError("Unsupported DNS record type")
    nameservers = _dns_nameservers()
    if not nameservers:
        return []
    query_id = int.from_bytes(secrets.token_bytes(2), "big")
    question = _encode_dns_name(hostname) + type_codes[record_type].to_bytes(2, "big") + b"\x00\x01"
    query = query_id.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
    loop = asyncio.get_running_loop()
    for nameserver in nameservers:
        family = socket.AF_INET6 if ":" in nameserver else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            address = (nameserver, 53, 0, 0) if family == socket.AF_INET6 else (nameserver, 53)
            async with asyncio.timeout(2.5):
                await loop.sock_connect(sock, address)
                await loop.sock_sendall(sock, query)
                packet = await loop.sock_recv(sock, 4096)
            if len(packet) < 12:
                continue
            response_id = int.from_bytes(packet[:2], "big")
            flags = int.from_bytes(packet[2:4], "big")
            questions = int.from_bytes(packet[4:6], "big")
            answers = int.from_bytes(packet[6:8], "big")
            if response_id != query_id or not flags & 0x8000 or flags & 0x0200 or flags & 0x000F:
                continue
            cursor = 12
            for _ in range(questions):
                _, cursor = _decode_dns_name(packet, cursor)
                cursor += 4
            values: list[str] = []
            for _ in range(min(answers, MAX_DNS_RECORDS_PER_TYPE)):
                _, cursor = _decode_dns_name(packet, cursor)
                if cursor + 10 > len(packet):
                    break
                rr_type = int.from_bytes(packet[cursor:cursor + 2], "big")
                rr_class = int.from_bytes(packet[cursor + 2:cursor + 4], "big")
                rdlength = int.from_bytes(packet[cursor + 8:cursor + 10], "big")
                cursor += 10
                if cursor + rdlength > len(packet):
                    break
                if rr_class == 1 and rr_type == type_codes[record_type]:
                    try:
                        value = _decode_dns_rdata(packet, cursor, rdlength, record_type)
                    except (UnicodeError, ValueError):
                        value = ""
                    if value:
                        values.append(_bounded(value))
                cursor += rdlength
            return values
        except (OSError, TimeoutError, ValueError):
            continue
        finally:
            sock.close()
    return []


async def _query_dns_records(hostname: str) -> dict[str, list[str]]:
    """Query common public DNS record types with strict time and result bounds."""
    results = await asyncio.gather(
        *(_dns_query(hostname, kind) for kind in DNS_RECORD_TYPES),
        return_exceptions=True,
    )
    return {
        kind: (values[:MAX_DNS_RECORDS_PER_TYPE] if isinstance(values, list) else [])
        for kind, values in zip(DNS_RECORD_TYPES, results, strict=True)
    }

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


async def _certificate_transparency(hostname: str) -> list[str]:
    """Fetch bounded passive CT observations; never probes discovered names."""
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(6.0), follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "Z-yron-Passive-CT/1.0"},
        ) as client:
            response = await client.get(
                "https://crt.sh/", params={"q": f"%.{hostname}", "output": "json"},
            )
            response.raise_for_status()
            if len(response.content) > 1_000_000:
                return []
            rows = response.json()
    except (httpx.HTTPError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    discovered: set[str] = set()
    suffix = f".{hostname.lower()}"
    for row in rows[:2000]:
        if not isinstance(row, dict):
            continue
        names = row.get("name_value", "")
        if not isinstance(names, str):
            continue
        for candidate in names.replace("\\n", "\n").splitlines():
            candidate = candidate.strip().lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            try:
                normalized = candidate.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            if normalized == hostname.lower() or normalized.endswith(suffix):
                if len(normalized) <= 253 and len(discovered) < 500:
                    discovered.add(normalized)
    return sorted(discovered)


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
    ct_names = await _certificate_transparency(hostname) if target.allow_certificate_transparency else []
    ct_subdomains = [
        {"hostname": name, "source": "certificate_transparency", "passive_only": True}
        for name in ct_names if name != hostname
    ]
    subdomains: list[dict[str, object]] = list(ct_subdomains)
    if target.allow_subdomains:
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_PROBES)
        candidates = await asyncio.gather(*(
            _probe_subdomain(label, hostname, semaphore)
            for label in SUBDOMAIN_LABELS[:MAX_SUBDOMAIN_CANDIDATES]
        ))
        subdomains.extend(item for item in candidates if item is not None)
    subdomains = list({str(item["hostname"]): item for item in subdomains}.values())

    # Port checks are restricted to explicit per-target authorization plus the
    # origin's own port. No default/common-port sweep is performed.
    service_ports = sorted({port, *target.allowed_service_ports})
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_PROBES)

    async def check_port(candidate_port: int) -> dict[str, object]:
        async with semaphore:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host=addresses[0], port=candidate_port), timeout=2.0,
                )
                writer.close()
                await writer.wait_closed()
                state = "open"
            except (OSError, TimeoutError):
                state = "closed_or_filtered"
            return {
                "host": hostname, "port": candidate_port, "transport": "tcp",
                "state": state,
                "scope_basis": "authorized_origin_port" if candidate_port == port
                    else "explicit_scope_service_port",
            }

    # DNS may legitimately return no globally routable address (NXDOMAIN, resolver\n    # outage, or a fully filtered answer). Never index an empty tuple or attempt\n    # a TCP connection without a validated destination.\n    service_results = await asyncio.gather(\n        *(check_port(candidate_port) for candidate_port in service_ports)\n    ) if addresses else []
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
        "services": service_results,
        "technology_fingerprint": technology,
        "endpoints": endpoints,
        "asset_graph": {"assets": assets, "relationships": edges},
        "coverage": {
            "dns_record_types": list(DNS_RECORD_TYPES) + ["PTR"],
            "subdomain_candidates_checked": len(SUBDOMAIN_LABELS[:MAX_SUBDOMAIN_CANDIDATES])
                if target.allow_subdomains else 0,
            "certificate_transparency_enabled": target.allow_certificate_transparency,
            "certificate_transparency_names": len(ct_names),
            "subdomain_discovery_exhaustive": False,
            "service_ports_checked": service_ports,
            "service_discovery_exhaustive": False,
            "http_paths_checked": list(DISCOVERY_PATHS),
            "response_bodies_read": 0,
            "redirects_followed": 0,
        },
        "limitations": [
            "Subdomain discovery uses a bounded candidate set; it is not exhaustive and performs no brute-force wordlist scan or zone transfer.",
            "Only the origin port and explicitly authorized service ports are checked; no port sweep is performed.",
            "Certificate Transparency names are passive observations only and are never probed automatically.",
            "HTTP discovery is header-only; recursive crawling is performed only by the separately authorized browser adapter.",
            "DNS answers are public metadata and do not independently establish ownership or authorization.",
        ],
    }
