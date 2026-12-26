"""Proof-of-control verification helpers for GitHub repositories and DNS domains.

Only fixed, trusted verification endpoints are contacted. User-controlled URLs are never fetched.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
from urllib.parse import urlsplit

import httpx

_CHALLENGE_PREFIX = "zyron-ownership="
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_GITHUB_HOST = "github.com"
_GITHUB_API = "https://api.github.com"
_DNS_JSON = "https://dns.google/resolve"


class OwnershipVerificationError(ValueError):
    """Raised when ownership proof cannot be established."""


def generate_challenge_token() -> str:
    """Return a high-entropy, URL/DNS-safe challenge token."""
    return secrets.token_urlsafe(36)


def token_digest(token: str) -> str:
    """Hash a challenge token before persistence."""
    if not _TOKEN_RE.fullmatch(token):
        raise OwnershipVerificationError("Malformed ownership challenge token")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def parse_github_repository(repository_url: str) -> tuple[str, str]:
    """Accept only canonical github.com owner/repository URLs."""
    parsed = urlsplit(repository_url)
    if parsed.scheme != "https" or parsed.hostname != _GITHUB_HOST:
        raise OwnershipVerificationError("Only HTTPS github.com repository URLs can be verified")
    try:
        port = parsed.port
    except ValueError as exc:
        raise OwnershipVerificationError("Repository URL port is invalid") from exc
    if parsed.username or parsed.password or port not in (None, 443) or parsed.query or parsed.fragment:
        raise OwnershipVerificationError("Repository URL authority is invalid")
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 2 or any(part in {".", ".."} for part in parts):
        raise OwnershipVerificationError("Repository URL must be https://github.com/owner/repository")
    owner, name = parts
    if name.endswith(".git"):
        name = name[:-4]
    if (
        not re.fullmatch(r"[A-Za-z0-9-]+", owner)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
        or name in {".", ".."}
        or len(owner) > 100
        or len(name) > 100
    ):
        raise OwnershipVerificationError("Repository owner or name is invalid")
    return owner, name


def normalize_domain(domain: str) -> str:
    """Normalize a DNS name and reject IP literals and unsafe syntax."""
    try:
        value = domain.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise OwnershipVerificationError("Invalid DNS domain") from exc
    if len(value) > 253 or not value or "/" in value or ":" in value:
        raise OwnershipVerificationError("Invalid DNS domain")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise OwnershipVerificationError("IP addresses cannot be verified with DNS TXT challenges")
    labels = value.split(".")
    if len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels):
        raise OwnershipVerificationError("Invalid DNS domain")
    return value


async def verify_github_file(repository_url: str, expected_digest: str) -> bool:
    """Verify a public repository contains the exact challenge file.

    The GitHub API host is fixed; no arbitrary URL is fetched.
    """
    owner, name = parse_github_repository(repository_url)
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Z-yron-Ownership-Verifier"}
    timeout = httpx.Timeout(8.0, connect=3.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=headers) as client:
        metadata = await client.get(f"{_GITHUB_API}/repos/{owner}/{name}")
        if metadata.status_code != 200:
            return False
        try:
            data = metadata.json()
        except ValueError:
            return False
        if not isinstance(data, dict) or data.get("full_name", "").lower() != f"{owner}/{name}".lower():
            return False
        branch = data.get("default_branch")
        if not isinstance(branch, str) or not branch or len(branch) > 255:
            return False
        response = await client.get(
            f"{_GITHUB_API}/repos/{owner}/{name}/contents/.well-known/zyron-ownership.txt",
            params={"ref": branch},
        )
        if response.status_code != 200:
            return False
        try:
            content_data = response.json()
        except ValueError:
            return False
        if not isinstance(content_data, dict) or content_data.get("type") != "file":
            return False
        encoded = content_data.get("content", "")
        if content_data.get("encoding") != "base64" or not isinstance(encoded, str) or len(encoded) > 8192:
            return False
        try:
            file_content = base64.b64decode("".join(encoded.split()), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        for line in file_content.splitlines():
            candidate = line.strip()
            if not candidate.startswith(_CHALLENGE_PREFIX):
                continue
            try:
                digest = token_digest(candidate.removeprefix(_CHALLENGE_PREFIX))
            except OwnershipVerificationError:
                continue
            if hmac.compare_digest(digest, expected_digest):
                return True
        return False


async def verify_dns_txt(domain: str, expected_digest: str) -> bool:
    """Verify the exact challenge value at _zyron-verification.<domain> via DNS-over-HTTPS."""
    normalized = normalize_domain(domain)
    name = f"_zyron-verification.{normalized}"
    timeout = httpx.Timeout(8.0, connect=3.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        response = await client.get(_DNS_JSON, params={"name": name, "type": "TXT", "do": "true"})
        if response.status_code != 200:
            return False
        try:
            payload = response.json()
        except ValueError:
            return False
    if not isinstance(payload, dict) or payload.get("Status") != 0 or not isinstance(payload.get("Answer", []), list):
        return False
    for answer in payload.get("Answer", []):
        if not isinstance(answer, dict) or answer.get("type") != 16:
            continue
        value = answer.get("data", "")
        if not isinstance(value, str):
            continue
        # DNS TXT strings may be split into quoted chunks; concatenate only quoted chunks.
        chunks = re.findall(r'"([^"]*)"', value)
        value_text = "".join(chunks)
        if not value_text.startswith(_CHALLENGE_PREFIX):
            continue
        try:
            digest = token_digest(value_text.removeprefix(_CHALLENGE_PREFIX))
        except OwnershipVerificationError:
            continue
        if hmac.compare_digest(digest, expected_digest):
            return True
    return False
