"""Ecosystem-native vulnerability version matching and NVD CPE logic."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from univers.version_range import (
    RANGE_CLASS_BY_SCHEMES,
    build_range_from_github_advisory_constraint,
)


class VersionRangeError(ValueError):
    """Raised when an affected-version range is malformed or unsupported."""


# Map ecosystem names from OSV/GHSA/NVD to the actual upstream version scheme.
_SCHEMES = {
    "pypi": "pypi", "python": "pypi",
    "npm": "npm", "pub": "npm", "swifturl": "npm", "swift": "npm",
    "github actions": "github", "actions": "github",
    "maven": "maven", "gradle": "maven",
    "nuget": "nuget",
    "rubygems": "gem", "gem": "gem",
    "go": "golang", "golang": "golang",
    "cargo": "cargo", "rust": "cargo", "crates.io": "cargo",
    "packagist": "composer", "composer": "composer",
    "hex": "hex", "erlang": "hex",
    "debian": "deb", "ubuntu": "deb",
    "alpine": "apk", "alpine linux": "apk",
    "rpm": "rpm", "red hat": "rpm", "red hat enterprise linux": "rpm", "rhel": "rpm", "fedora": "rpm",
    "rocky linux": "rpm", "almalinux": "rpm", "amazon linux": "rpm",
    "oracle linux": "rpm", "suse": "rpm", "suse linux enterprise server": "rpm",
    "opensuse": "rpm", "photon": "rpm", "photon os": "rpm",
    "arch": "alpm", "arch linux": "alpm",
    "gentoo": "ebuild",
    "conan": "conan",
    "nginx": "nginx", "openssl": "openssl", "apache": "apache",
    "mozilla": "mozilla", "mattermost": "mattermost",
}


def _scheme_for_ecosystem(ecosystem: str) -> str:
    scheme = _SCHEMES.get(ecosystem.strip().casefold())
    if not scheme or scheme not in RANGE_CLASS_BY_SCHEMES:
        raise VersionRangeError(f"No native comparator is registered for ecosystem: {ecosystem}")
    return scheme


def _version_class(scheme: str):
    range_class = RANGE_CLASS_BY_SCHEMES.get(scheme)
    if range_class is None or range_class.version_class is None:
        raise VersionRangeError(f"Version scheme is unavailable: {scheme}")
    return range_class.version_class


def compare_ecosystem_versions(ecosystem: str, left: str, right: str) -> int:
    """Delegate ordering to AboutCode Univers' ecosystem-specific implementations."""
    scheme = _scheme_for_ecosystem(ecosystem)
    try:
        version_class = _version_class(scheme)
        a, b = version_class(left), version_class(right)
        return (a > b) - (a < b)
    except (ValueError, TypeError, AttributeError) as exc:
        raise VersionRangeError("Invalid version for the selected ecosystem") from exc


def compare_versions(left: str, right: str) -> int:
    """Legacy conservative token comparator retained for CPE identifiers only."""
    def parts(value: str) -> tuple[tuple[int, object], ...]:
        text = value.strip().lstrip("vV")
        if not text or len(text) > 128 or not re.fullmatch(r"[0-9A-Za-z.+_-]+", text):
            raise VersionRangeError("Unsupported CPE version format")
        tokens = re.findall(r"[0-9]+|[A-Za-z]+", text)
        if not tokens:
            raise VersionRangeError("Version has no comparable components")
        return tuple(
            (1, int(token)) if token.isdigit() else (0, token.lower())
            for token in tokens
        )

    a, b = list(parts(left)), list(parts(right))
    size = max(len(a), len(b))
    a.extend([(1, 0)] * (size - len(a)))
    b.extend([(1, 0)] * (size - len(b)))
    for x, y in zip(a, b, strict=True):
        if x != y:
            if x[0] != y[0]:
                return 1 if x[0] > y[0] else -1
            return (x[1] > y[1]) - (x[1] < y[1])
    return 0


def matches_event_range(
    version: str, events: Sequence[Mapping[str, Any]], ecosystem: str | None = None,
) -> bool:
    if not events or len(events) > 64:
        raise VersionRangeError("Affected range must contain 1..64 events")
    compare = (
        (lambda a, b: compare_ecosystem_versions(ecosystem, a, b))
        if ecosystem else compare_versions
    )
    active = False
    matched = False
    for event in events:
        if len(event) != 1:
            raise VersionRangeError("Each range event must contain one boundary")
        kind, boundary = next(iter(event.items()))
        if not isinstance(boundary, str):
            raise VersionRangeError("Range boundary must be a string")
        if kind == "introduced":
            active = boundary == "0" or compare(version, boundary) >= 0
        elif kind == "fixed":
            if active and compare(version, boundary) < 0:
                matched = True
            active = False
        elif kind == "last_affected":
            if active and compare(version, boundary) <= 0:
                matched = True
            active = False
        else:
            raise VersionRangeError("Unsupported affected range event")
    return matched or active


def _match_ghsa_range(version: str, raw: str, ecosystem: str) -> bool:
    scheme = _scheme_for_ecosystem(ecosystem)
    if len(raw) > 512:
        raise VersionRangeError("GHSA range expression is too large")
    try:
        version_class = _version_class(scheme)
        version_range = build_range_from_github_advisory_constraint(scheme, raw)
        return version_class(version) in version_range
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise VersionRangeError("Unsupported native GHSA range expression") from exc


def _cpe_leaf_matches(
    leaf: Mapping[str, Any], inventory: Sequence[Mapping[str, Any]],
    target_identity: tuple[str, str, str],
) -> bool | None:
    criteria = leaf.get("criteria")
    if not isinstance(criteria, str):
        return None
    parts = criteria.split(":")
    if len(parts) < 6:
        return None
    name = f"{parts[3]}:{parts[4]}"
    candidates = [
        item for item in inventory
        if str(item.get("ecosystem", "")).casefold() == "cpe"
        and str(item.get("name", "")).casefold() == name.casefold()
    ]
    if not inventory and name.casefold() == target_identity[1].casefold():
        candidates = [{"ecosystem": "cpe", "name": name, "version": target_identity[2]}]
    if not candidates:
        return False if inventory else None
    for candidate in candidates:
        installed = candidate.get("installed_version", candidate.get("version"))
        if not isinstance(installed, str):
            continue
        try:
            if parts[5] not in {"*", "-"} and compare_versions(installed, parts[5]) != 0:
                continue
            for key, op in (
                ("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                ("versionEndIncluding", "<="), ("versionEndExcluding", "<"),
            ):
                boundary = leaf.get(key)
                if boundary:
                    comparison = compare_versions(installed, str(boundary))
                    if not {">=": comparison >= 0, ">": comparison > 0,
                            "<=": comparison <= 0, "<": comparison < 0}[op]:
                        break
            else:
                return True
        except VersionRangeError:
            return None
    return False


def evaluate_nvd_configuration(
    expression: Mapping[str, Any], inventory: Sequence[Mapping[str, Any]],
    target_identity: tuple[str, str, str],
) -> bool | None:
    """Evaluate NVD AND/OR/negate trees; absent inventory facts remain unknown."""
    if expression.get("kind") == "cpe":
        return _cpe_leaf_matches(expression, inventory, target_identity)
    children, operator = expression.get("children"), expression.get("operator")
    if not isinstance(children, list) or operator not in {"AND", "OR"}:
        return None
    values = [
        evaluate_nvd_configuration(child, inventory, target_identity)
        for child in children if isinstance(child, Mapping)
    ]
    if not values:
        return None
    if operator == "AND":
        result = False if False in values else True if all(v is True for v in values) else None
    else:
        result = True if True in values else False if all(v is False for v in values) else None
    return None if result is None else (not result if expression.get("negate") is True else result)


def package_is_affected(
    *, ecosystem: str, package_name: str, installed_version: str,
    affected_packages: Sequence[Mapping[str, Any]],
    inventory: Sequence[Mapping[str, Any]] | None = None,
) -> bool:
    eco, name = ecosystem.strip().casefold(), package_name.strip().casefold()
    if not eco or not name:
        return False
    for package in affected_packages:
        if str(package.get("ecosystem", "")).casefold() != eco or str(package.get("name", "")).casefold() != name:
            continue
        versions = package.get("versions", [])
        if isinstance(versions, list):
            for candidate in versions:
                if isinstance(candidate, str):
                    try:
                        if compare_ecosystem_versions(ecosystem, installed_version, candidate) == 0:
                            return True
                    except VersionRangeError:
                        continue
        ranges = package.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for item in ranges:
            if not isinstance(item, Mapping):
                continue
            kind = item.get("type")
            if kind in {"ECOSYSTEM", "SEMVER"} and isinstance(item.get("events"), list):
                if matches_event_range(installed_version, item["events"], ecosystem):
                    return True
            elif kind == "GHSA_RANGE" and isinstance(item.get("raw"), str):
                if _match_ghsa_range(installed_version, item["raw"], ecosystem):
                    return True
            elif kind == "NVD_CPE_CONFIGURATION" and isinstance(item.get("expression"), Mapping):
                result = evaluate_nvd_configuration(
                    item["expression"], list(inventory or []), (eco, name, installed_version),
                )
                if result is True:
                    return True
    return False
