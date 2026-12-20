"""Fail-closed destination checks for resolved scanner addresses.

Call this after resolving a hostname and immediately before connecting. Every DNS
answer must be globally routable; mixed public/private answer sets are rejected to
reduce DNS-rebinding and multi-address bypass risks. The transport must still pin
the validated address for the connection rather than resolving the hostname again.
"""
from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address
from collections.abc import Iterable

IPAddress = IPv4Address | IPv6Address


class UnsafeDestination(ValueError):
    """Raised when a resolved destination is not safe for outbound assessment."""


def validate_resolved_addresses(addresses: Iterable[str]) -> tuple[IPAddress, ...]:
    """Return normalized public IPs or reject the entire DNS answer set.

    Empty, malformed, scoped IPv6, loopback, private, link-local, multicast,
    reserved, unspecified, documentation and other non-global addresses fail closed.
    IPv4-mapped IPv6 is checked using its embedded IPv4 address as well.
    """
    raw = tuple(addresses)
    if not raw:
        raise UnsafeDestination("DNS resolution returned no addresses")

    normalized: list[IPAddress] = []
    seen: set[str] = set()
    for value in raw:
        if not isinstance(value, str) or "%" in value:
            raise UnsafeDestination("Invalid or scoped destination address")
        try:
            parsed = ip_address(value)
        except ValueError as exc:
            raise UnsafeDestination("DNS returned an invalid IP address") from exc

        effective = parsed.ipv4_mapped if isinstance(parsed, IPv6Address) else parsed
        if effective is not None and (
            not effective.is_global or effective.is_multicast or effective.is_reserved
            or effective.is_loopback or effective.is_private or effective.is_link_local
            or effective.is_unspecified
        ):
            raise UnsafeDestination("Destination resolves to a non-public address")
        if (
            not parsed.is_global or parsed.is_multicast or parsed.is_reserved
            or parsed.is_loopback or parsed.is_private or parsed.is_link_local
            or parsed.is_unspecified
        ):
            raise UnsafeDestination("Destination resolves to a non-public address")

        canonical = str(parsed)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(parsed)

    return tuple(normalized)
