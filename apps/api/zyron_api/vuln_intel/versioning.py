"""Conservative OSV-style affected-version range evaluation."""
from __future__ import annotations
import re
from collections.abc import Mapping, Sequence
from typing import Any

class VersionRangeError(ValueError):
    """Raised when an affected-version range is malformed or ambiguous."""

def _parts(value: str) -> tuple[tuple[int, object], ...]:
    text = value.strip().lstrip("vV")
    if not text or len(text) > 128 or not re.fullmatch(r"[0-9A-Za-z.+_-]+", text):
        raise VersionRangeError("Unsupported version format")
    tokens = re.findall(r"[0-9]+|[A-Za-z]+", text)
    if not tokens:
        raise VersionRangeError("Version has no comparable components")
    return tuple((1, int(token)) if token.isdigit() else (0, token.lower()) for token in tokens)

def compare_versions(left: str, right: str) -> int:
    """Compare numeric components without float coercion."""
    a, b = list(_parts(left)), list(_parts(right))
    size = max(len(a), len(b))
    a.extend([(1, 0)] * (size - len(a)))
    b.extend([(1, 0)] * (size - len(b)))
    for x, y in zip(a, b, strict=True):
        if x != y:
            if x[0] != y[0]:
                return 1 if x[0] > y[0] else -1
            return 1 if x[1] > y[1] else -1
    return 0

def matches_event_range(version: str, events: Sequence[Mapping[str, Any]]) -> bool:
    """Match introduced-inclusive, fixed-exclusive, last_affected-inclusive ranges."""
    if not events or len(events) > 64:
        raise VersionRangeError("Affected range must contain 1..64 events")
    active = False
    matched = False
    for event in events:
        if len(event) != 1:
            raise VersionRangeError("Each range event must contain one boundary")
        kind, boundary = next(iter(event.items()))
        if kind == "introduced":
            if not isinstance(boundary, str):
                raise VersionRangeError("introduced boundary must be a string")
            active = boundary == "0" or compare_versions(version, boundary) >= 0
        elif kind == "fixed":
            if not isinstance(boundary, str):
                raise VersionRangeError("fixed boundary must be a string")
            if active and compare_versions(version, boundary) < 0:
                matched = True
            active = False
        elif kind == "last_affected":
            if not isinstance(boundary, str):
                raise VersionRangeError("last_affected boundary must be a string")
            if active and compare_versions(version, boundary) <= 0:
                matched = True
            active = False
        else:
            raise VersionRangeError("Unsupported affected range event")
    return matched or active

def package_is_affected(*, ecosystem: str, package_name: str, installed_version: str, affected_packages: Sequence[Mapping[str, Any]]) -> bool:
    """Match exact ecosystem/name identity and declared affected ranges."""
    eco, name = ecosystem.strip().casefold(), package_name.strip().casefold()
    if not eco or not name:
        return False
    for package in affected_packages:
        if str(package.get("ecosystem", "")).casefold() != eco or str(package.get("name", "")).casefold() != name:
            continue
        versions = package.get("versions", [])
        if isinstance(versions, list) and any(
            isinstance(candidate, str) and candidate.casefold() == installed_version.strip().casefold()
            for candidate in versions
        ):
            return True
        ranges = package.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for item in ranges:
            if isinstance(item, Mapping) and item.get("type") in {"ECOSYSTEM", "SEMVER"} and isinstance(item.get("events"), list):
                if matches_event_range(installed_version, item["events"]):
                    return True
    return False
