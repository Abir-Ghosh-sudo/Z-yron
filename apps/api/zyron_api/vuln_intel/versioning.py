"""Ecosystem-aware affected-version and NVD CPE configuration evaluation."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from packaging.version import InvalidVersion, Version


class VersionRangeError(ValueError):
    """Raised when an affected-version range is malformed or ambiguous."""


def _semver_parts(value: str) -> tuple[int, int, int, tuple[tuple[int, object], ...]]:
    text = value.strip().lstrip("vV").split("+", 1)[0]
    match = re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?",
        text,
    )
    if not match:
        raise VersionRangeError("Invalid SemVer version")
    prerelease: list[tuple[int, object]] = []
    if match.group(4):
        for token in match.group(4).split("."):
            if not token or (token.isdigit() and len(token) > 1 and token.startswith("0")):
                raise VersionRangeError("Invalid SemVer prerelease identifier")
            prerelease.append((0, int(token)) if token.isdigit() else (1, token))
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), tuple(prerelease)


def _compare_semver(left: str, right: str) -> int:
    a, b = _semver_parts(left), _semver_parts(right)
    if a[:3] != b[:3]:
        return (a[:3] > b[:3]) - (a[:3] < b[:3])
    ap, bp = a[3], b[3]
    if not ap and bp:
        return 1
    if ap and not bp:
        return -1
    for x, y in zip(ap, bp):
        if x != y:
            if x[0] != y[0]:
                return 1 if x[0] > y[0] else -1
            return (x[1] > y[1]) - (x[1] < y[1])
    return (len(ap) > len(bp)) - (len(ap) < len(bp))


def _compare_debian(left: str, right: str) -> int:
    def split(value: str) -> tuple[int, str, str]:
        text = value.strip()
        if not text or len(text) > 128:
            raise VersionRangeError("Invalid Debian version")
        epoch = 0
        if ":" in text:
            raw_epoch, text = text.split(":", 1)
            if not raw_epoch.isdigit():
                raise VersionRangeError("Invalid Debian epoch")
            epoch = int(raw_epoch)
        upstream, separator, revision = text.rpartition("-")
        if not separator:
            upstream, revision = text, "0"
        if not upstream or not revision:
            raise VersionRangeError("Invalid Debian version")
        return epoch, upstream, revision

    def order(char: str) -> int:
        if char == "~":
            return -1
        if not char:
            return 0
        if char.isalpha():
            return ord(char)
        return ord(char) + 256

    def verrevcmp(a: str, b: str) -> int:
        i = j = 0
        while i < len(a) or j < len(b):
            while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
                ca = a[i] if i < len(a) and not a[i].isdigit() else ""
                cb = b[j] if j < len(b) and not b[j].isdigit() else ""
                oa, ob = order(ca), order(cb)
                if oa != ob:
                    return (oa > ob) - (oa < ob)
                if ca:
                    i += 1
                if cb:
                    j += 1
            while i < len(a) and a[i] == "0":
                i += 1
            while j < len(b) and b[j] == "0":
                j += 1
            ia, jb = i, j
            while ia < len(a) and a[ia].isdigit():
                ia += 1
            while jb < len(b) and b[jb].isdigit():
                jb += 1
            if ia - i != jb - j:
                return 1 if ia - i > jb - j else -1
            if a[i:ia] != b[j:jb]:
                return (a[i:ia] > b[j:jb]) - (a[i:ia] < b[j:jb])
            i, j = ia, jb
        return 0

    ae, au, ar = split(left)
    be, bu, br = split(right)
    if ae != be:
        return (ae > be) - (ae < be)
    result = verrevcmp(au, bu)
    return result if result else verrevcmp(ar, br)


def _compare_maven(left: str, right: str) -> int:
    qualifier_order = {
        "alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3,
        "rc": -2, "cr": -2, "snapshot": -1, "": 0, "final": 0, "ga": 0,
        "release": 0, "sp": 1,
    }

    def parse(value: str) -> tuple[list[int], tuple[int, Any]]:
        text = value.strip().lower()
        if not text or len(text) > 128:
            raise VersionRangeError("Invalid Maven version")
        match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)(.*)", text)
        if not match:
            raise VersionRangeError("Invalid Maven version")
        numeric = [int(item) for item in match.group(1).split(".")]
        while len(numeric) > 1 and numeric[-1] == 0:
            numeric.pop()
        suffix = match.group(2).strip("-._+")
        if not suffix:
            qualifier: tuple[int, Any] = (1, 0)
        else:
            qmatch = re.match(r"([a-z]+)(.*)", suffix)
            if qmatch:
                qname, qtail = qmatch.groups()
                qvalue = qualifier_order.get(qname, qname)
                qualifier = (1, qvalue)
                if qtail:
                    numeric_tail = re.fullmatch(r"[.-]?([0-9]+)", qtail)
                    if numeric_tail:
                        qualifier = (1, (qvalue, int(numeric_tail.group(1))))
            elif suffix.isdigit():
                qualifier = (2, int(suffix))
            else:
                raise VersionRangeError("Unsupported Maven qualifier")
        return numeric, qualifier

    a, aq = parse(left)
    b, bq = parse(right)
    size = max(len(a), len(b))
    a.extend([0] * (size - len(a)))
    b.extend([0] * (size - len(b)))
    if a != b:
        return (a > b) - (a < b)
    if aq[0] != bq[0]:
        return (aq[0] > bq[0]) - (aq[0] < bq[0])
    return (aq[1] > bq[1]) - (aq[1] < bq[1])


def _legacy_parts(value: str) -> tuple[tuple[int, object], ...]:
    text = value.strip().lstrip("vV")
    if not text or len(text) > 128 or not re.fullmatch(r"[0-9A-Za-z.+_-]+", text):
        raise VersionRangeError("Unsupported version format")
    tokens = re.findall(r"[0-9]+|[A-Za-z]+", text)
    if not tokens:
        raise VersionRangeError("Version has no comparable components")
    return tuple((1, int(token)) if token.isdigit() else (0, token.lower()) for token in tokens)


def compare_versions(left: str, right: str) -> int:
    """Backward-compatible comparator for legacy callers."""
    a, b = list(_legacy_parts(left)), list(_legacy_parts(right))
    size = max(len(a), len(b))
    a.extend([(1, 0)] * (size - len(a)))
    b.extend([(1, 0)] * (size - len(b)))
    for x, y in zip(a, b, strict=True):
        if x != y:
            if x[0] != y[0]:
                return 1 if x[0] > y[0] else -1
            return (x[1] > y[1]) - (x[1] < y[1])
    return 0


def compare_ecosystem_versions(ecosystem: str, left: str, right: str) -> int:
    """Use native semantics for supported ecosystems; unknown ecosystems fail closed."""
    eco = ecosystem.strip().casefold()
    try:
        if eco in {"pypi", "python"}:
            a, b = Version(left), Version(right)
            return (a > b) - (a < b)
        if eco in {"npm", "cargo", "crates.io", "go", "golang", "nuget",
                   "rubygems", "pub", "swifturl", "packagist", "composer"}:
            return _compare_semver(left, right)
        if eco in {"maven", "gradle"}:
            return _compare_maven(left, right)
        if eco in {"debian", "ubuntu"}:
            return _compare_debian(left, right)
        if eco == "cpe":
            return compare_versions(left, right)
    except (InvalidVersion, ValueError) as exc:
        raise VersionRangeError("Invalid ecosystem version") from exc
    raise VersionRangeError(f"No native comparator is registered for ecosystem: {ecosystem}")


def matches_event_range(
    version: str, events: Sequence[Mapping[str, Any]], ecosystem: str | None = None,
) -> bool:
    if not events or len(events) > 64:
        raise VersionRangeError("Affected range must contain 1..64 events")
    compare = (lambda a, b: compare_ecosystem_versions(ecosystem, a, b)) if ecosystem else compare_versions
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
    clauses = [part.strip() for part in raw.split(",") if part.strip()]
    if not clauses or len(clauses) > 16:
        raise VersionRangeError("Unsupported GHSA range expression")
    for clause in clauses:
        match = re.fullmatch(r"(>=|<=|>|<|=|==)\s*([0-9A-Za-z.+_-]{1,128})", clause)
        if not match:
            raise VersionRangeError("Unsupported GHSA range syntax")
        result = compare_ecosystem_versions(ecosystem, version, match.group(2))
        op = match.group(1)
        if not {">=": result >= 0, "<=": result <= 0, ">": result > 0,
                "<": result < 0, "=": result == 0, "==": result == 0}[op]:
            return False
    return True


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
            if parts[5] not in {"*", "-"} and compare_ecosystem_versions("cpe", installed, parts[5]) != 0:
                continue
            for key, op in (
                ("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                ("versionEndIncluding", "<="), ("versionEndExcluding", "<"),
            ):
                boundary = leaf.get(key)
                if boundary:
                    comparison = compare_ecosystem_versions("cpe", installed, str(boundary))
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
    """Evaluate NVD boolean trees; missing inventory facts remain unknown."""
    if expression.get("kind") == "cpe":
        return _cpe_leaf_matches(expression, inventory, target_identity)
    children, operator = expression.get("children"), expression.get("operator")
    if not isinstance(children, list) or operator not in {"AND", "OR"}:
        return None
    values = [evaluate_nvd_configuration(x, inventory, target_identity)
              for x in children if isinstance(x, Mapping)]
    if not values:
        return None
    result = (
        False if False in values else True if all(x is True for x in values) else None
    ) if operator == "AND" else (
        True if True in values else False if all(x is False for x in values) else None
    )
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
