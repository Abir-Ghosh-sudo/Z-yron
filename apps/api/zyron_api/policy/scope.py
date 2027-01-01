"""Deterministic scope validation for authorized security assessments.

This module deliberately contains no scanner or network execution code. It validates
an explicit authorization declaration and produces an immutable scope snapshot that
future workers must enforce before every action.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Literal
from uuid import UUID
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ScopeError(ValueError):
    """Raised when an assessment target is not covered by its approved scope."""


class AuthorizedTarget(BaseModel):
    """A single explicitly authorized HTTP(S) origin."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    origin: str = Field(min_length=8, max_length=2048)
    allow_subdomains: bool = False
    allow_certificate_transparency: bool = False
    allow_recursive_crawl: bool = False
    allow_javascript_discovery: bool = False
    allowed_service_ports: tuple[int, ...] = Field(default=(), max_length=64)
    max_crawl_pages: int = Field(default=25, ge=1, le=100)
    max_crawl_depth: int = Field(default=2, ge=0, le=4)

    @model_validator(mode="after")
    def validate_discovery_permissions(self) -> AuthorizedTarget:
        if self.allow_javascript_discovery and not self.allow_recursive_crawl:
            raise ValueError("JavaScript discovery requires recursive crawl authorization")
        if len(set(self.allowed_service_ports)) != len(self.allowed_service_ports):
            raise ValueError("Duplicate authorized service ports are not allowed")
        if any(port < 1 or port > 65535 for port in self.allowed_service_ports):
            raise ValueError("Authorized service ports must be between 1 and 65535")
        return self

    @field_validator("origin")
    @classmethod
    def normalize_origin(cls, value: str) -> str:
        parsed = urlsplit(value.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("Only http and https origins are supported")
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Origin must contain a hostname and no embedded credentials")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("Provide an origin only; paths, query strings and fragments are not allowed")
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid hostname") from exc
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Origin contains an invalid port") from exc
        try:
            literal = ip_address(host)
        except ValueError:
            literal = None
        if literal is not None and not literal.is_global:
            raise ValueError("Private, loopback, link-local and reserved IP literals are not allowed")
        default_port = (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)
        authority_host = f"[{host}]" if ":" in host else host
        authority = authority_host if port is None or default_port else f"{authority_host}:{port}"
        return f"{parsed.scheme.lower()}://{authority}"


class AuthorizationDeclaration(BaseModel):
    """User-provided authorization record; not a substitute for legal verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    authorization_ref: str = Field(min_length=3, max_length=200)
    authorized_by: str = Field(min_length=2, max_length=200)
    confirmed: Literal[True]
    valid_until: datetime

    @field_validator("valid_until")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("valid_until must include a timezone")
        return value.astimezone(UTC)


class ScopeSnapshot(BaseModel):
    """Immutable, hash-addressed scope record attached to a future scan."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot_id: str
    owner_id: str = Field(default="legacy-unassigned", min_length=1, max_length=200)
    project_id: UUID | None = None
    created_at: datetime
    authorization: AuthorizationDeclaration
    targets: tuple[AuthorizedTarget, ...] = Field(min_length=1, max_length=100)
    allowed_test_categories: tuple[str, ...] = Field(min_length=1, max_length=30)
    request_rate_per_minute: int = Field(default=30, ge=1, le=120)
    destructive_testing: Literal[False] = False

    @model_validator(mode="after")
    def ensure_unique_targets(self) -> ScopeSnapshot:
        origins = [target.origin for target in self.targets]
        if len(origins) != len(set(origins)):
            raise ValueError("Duplicate authorized origins are not allowed")
        return self


class ScopeRequest(BaseModel):
    """Input used to create a scope snapshot."""

    model_config = ConfigDict(extra="forbid")

    authorization: AuthorizationDeclaration
    project_id: UUID | None = None
    targets: list[AuthorizedTarget] = Field(min_length=1, max_length=100)
    allowed_test_categories: list[str] = Field(min_length=1, max_length=30)
    request_rate_per_minute: int = Field(default=30, ge=1, le=120)

    @field_validator("allowed_test_categories")
    @classmethod
    def normalize_categories(cls, values: list[str]) -> list[str]:
        normalized = [value.strip().lower() for value in values]
        if any(not value or len(value) > 64 for value in normalized):
            raise ValueError("Test categories must be non-empty and at most 64 characters")
        if len(normalized) != len(set(normalized)):
            raise ValueError("Duplicate test categories are not allowed")
        return normalized


def create_scope_snapshot(
    request: ScopeRequest, *, owner_id: str = "legacy-unassigned", now: datetime | None = None
) -> ScopeSnapshot:
    """Create a stable immutable snapshot after checking authorization validity."""
    current = (now or datetime.now(UTC)).astimezone(UTC)
    if request.authorization.valid_until <= current:
        raise ScopeError("Authorization declaration has expired")

    if not owner_id.strip() or len(owner_id) > 200:
        raise ScopeError("A valid authenticated owner is required")

    canonical = {
        "owner_id": owner_id,
        "project_id": str(request.project_id) if request.project_id else None,
        "created_at": current.isoformat(),
        "authorization_ref": request.authorization.authorization_ref,
        "authorized_by": request.authorization.authorized_by,
        "valid_until": request.authorization.valid_until.isoformat(),
        "targets": sorted(
            [item.model_dump(mode="json") for item in request.targets],
            key=lambda item: item["origin"],
        ),
        "categories": sorted(request.allowed_test_categories),
        "request_rate_per_minute": request.request_rate_per_minute,
    }
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return ScopeSnapshot(
        snapshot_id=f"scope_{digest[:24]}",
        owner_id=owner_id,
        project_id=request.project_id,
        created_at=current,
        authorization=request.authorization,
        targets=tuple(request.targets),
        allowed_test_categories=tuple(request.allowed_test_categories),
        request_rate_per_minute=request.request_rate_per_minute,
    )



def project_targets_allow_scope(
    requested: Iterable[AuthorizedTarget], registered: Iterable[Mapping[str, object]]
) -> bool:
    """Return whether requested origins and subdomain privileges fit project registration."""
    permissions = {
        item.get("origin"): item.get("allow_subdomains", False)
        for item in registered
        if isinstance(item.get("origin"), str) and isinstance(item.get("allow_subdomains", False), bool)
    }
    for target in requested:
        item = next((entry for entry in registered if entry.get("origin") == target.origin), None)
        if item is None:
            return False
        registered_subdomains = permissions.get(target.origin)
        if registered_subdomains is None:
            return False
        if target.allow_subdomains and registered_subdomains is not True:
            return False
        for permission in (
            "allow_certificate_transparency", "allow_recursive_crawl",
            "allow_javascript_discovery",
        ):
            if getattr(target, permission) and item.get(permission) is not True:
                return False
        registered_ports = item.get("allowed_service_ports", [])
        if not isinstance(registered_ports, list) or not set(target.allowed_service_ports).issubset(
            {port for port in registered_ports if isinstance(port, int)}
        ):
            return False
        if target.max_crawl_pages > int(item.get("max_crawl_pages", 25) or 25):
            return False
        if target.max_crawl_depth > int(item.get("max_crawl_depth", 2) or 2):
            return False
    return True

def is_target_in_scope(target_url: str, snapshot: ScopeSnapshot) -> bool:
    """Check an HTTP(S) URL against the frozen origin allowlist."""
    parsed = urlsplit(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False

    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        port = parsed.port
    except (UnicodeError, ValueError):
        return False

    default_port = (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)
    candidate_port = None if port is None or default_port else port

    for target in snapshot.targets:
        allowed = urlsplit(target.origin)
        allowed_port = allowed.port
        allowed_default = (allowed.scheme == "http" and allowed_port == 80) or (
            allowed.scheme == "https" and allowed_port == 443
        )
        normalized_allowed_port = None if allowed_port is None or allowed_default else allowed_port
        if parsed.scheme != allowed.scheme or candidate_port != normalized_allowed_port:
            continue
        allowed_host = (allowed.hostname or "").lower()
        if host == allowed_host:
            return True
        if target.allow_subdomains and host.endswith(f".{allowed_host}"):
            return True
    return False


def enforce_scope(target_url: str, snapshot: ScopeSnapshot) -> None:
    """Fail closed when a requested URL is outside the immutable scope."""
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise ScopeError("Authorization declaration has expired")
    if not is_target_in_scope(target_url, snapshot):
        raise ScopeError("Target is outside the approved scope")


def is_public_ip_literal(hostname: str) -> bool:
    """Return whether a literal IP is globally routable; DNS resolution is not performed."""
    try:
        return ip_address(hostname).is_global
    except ValueError:
        return False
