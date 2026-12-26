"""Offline software-composition inventory for bounded project manifests.

This module inventories declared and locked dependencies only. It does not claim
that a package is vulnerable; advisory matching is a separate provenance-aware step.
No project code is imported or executed and no network requests are made.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import asdict, dataclass
from typing import Any

from zyron_api.security_testing.models import SourceFile

MAX_MANIFESTS = 100
MAX_TOTAL_BYTES = 2_000_000
MAX_ENTRIES = 20_000
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,199}$")
_REQUIREMENT = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$"
)
_GO_MODULE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._~+/-]*)\s+(v?\d+\.[^\s]+)$")


@dataclass(frozen=True, slots=True)
class Dependency:
    ecosystem: str
    name: str
    version_spec: str
    manifest: str
    direct: bool = True

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


def _clean_name(value: str) -> str:
    name = value.strip()
    if not _NAME.fullmatch(name):
        raise ValueError("dependency name is invalid or oversized")
    return name


def _dependency(ecosystem: str, name: str, version: str, manifest: str) -> Dependency:
    clean = name.strip()
    if ecosystem == "npm" and clean.startswith("@"):
        if not re.fullmatch(r"@[A-Za-z0-9][A-Za-z0-9_.-]{0,199}/[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", clean):
            raise ValueError("scoped npm dependency name is invalid")
    elif ecosystem == "Go":
        if len(clean) > 512 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~+-]*(?:/[A-Za-z0-9][A-Za-z0-9._~+-]*)*", clean):
            raise ValueError("Go module path is invalid")
    else:
        clean = _clean_name(clean)
    return Dependency(ecosystem, clean, version.strip()[:512], manifest)


def _requirements(content: str, path: str) -> list[Dependency]:
    result: list[Dependency] = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(("-", "--")):
            continue
        line = line.split(";", 1)[0].strip()
        match = _REQUIREMENT.match(line)
        if not match:
            continue
        name, spec = match.groups()
        result.append(_dependency("PyPI", name, spec.strip(), path))
    return result


def _pyproject(content: str, path: str) -> list[Dependency]:
    data = tomllib.loads(content)
    project = data.get("project", {})
    declarations = list(project.get("dependencies", []))
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for values in optional.values():
            if isinstance(values, list):
                declarations.extend(values)
    result: list[Dependency] = []
    for declaration in declarations:
        if not isinstance(declaration, str):
            continue
        match = _REQUIREMENT.match(declaration.split(";", 1)[0].strip())
        if match:
            result.append(_dependency("PyPI", match.group(1), match.group(2).strip(), path))
    return result


def _package_json(content: str, path: str) -> list[Dependency]:
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("package.json must contain an object")
    result: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        values = data.get(section, {})
        if not isinstance(values, dict):
            raise ValueError(f"{section} must contain an object")
        for name, version in values.items():
            if not isinstance(name, str) or not isinstance(version, str):
                raise ValueError("package dependency names and versions must be strings")
            result.append(_dependency("npm", name, version, path))
    return result


def _package_lock(content: str, path: str) -> list[Dependency]:
    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError("package lock must contain an object")
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        raise ValueError("package lock packages must contain an object")
    result: list[Dependency] = []
    for package_path, metadata in packages.items():
        if not package_path or package_path == "" or not isinstance(metadata, dict):
            continue
        if not package_path.startswith("node_modules/"):
            continue
        name = package_path[len("node_modules/"):]
        if "/node_modules/" in name:
            name = name.rsplit("/node_modules/", 1)[-1]
        version = metadata.get("version")
        if isinstance(version, str) and version:
            result.append(_dependency("npm", name, version, path))
    return result


def _cargo_lock(content: str, path: str) -> list[Dependency]:
    data = tomllib.loads(content)
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock package section must be an array")
    result: list[Dependency] = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        name, version = package.get("name"), package.get("version")
        if isinstance(name, str) and isinstance(version, str):
            result.append(_dependency("crates.io", name, version, path))
    return result


def _go_mod(content: str, path: str) -> list[Dependency]:
    result: list[Dependency] = []
    in_require = False
    for raw in content.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        candidate = line
        if candidate.startswith("require "):
            candidate = candidate[len("require "):]
        match = _GO_MODULE.match(candidate)
        if match and (in_require or candidate == line or line.startswith("require ")):
            result.append(_dependency("Go", match.group(1), match.group(2), path))
        elif in_require or line.startswith("require "):
            raise ValueError("Go module requirement is malformed or has an invalid module path")
    return result


def analyze_dependency_manifests(files: list[SourceFile]) -> dict[str, Any]:
    """Return a deterministic offline dependency inventory from recognized manifests."""
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_MANIFESTS:
        raise ValueError("manifest bundle must contain between 1 and 100 files")
    if sum(len(item.content.encode("utf-8")) for item in files) > MAX_TOTAL_BYTES:
        raise ValueError("manifest bundle exceeds the 2 MB limit")

    dependencies: dict[tuple[str, str, str, str], Dependency] = {}
    recognized: list[str] = []
    unsupported: list[str] = []
    for item in files:
        path = item.path
        name = path.rsplit("/", 1)[-1].lower()
        parser = {
            "requirements.txt": _requirements,
            "pyproject.toml": _pyproject,
            "package.json": _package_json,
            "package-lock.json": _package_lock,
            "cargo.lock": _cargo_lock,
            "go.mod": _go_mod,
        }.get(name)
        if parser is None:
            unsupported.append(path)
            continue
        parsed = parser(item.content, path)
        recognized.append(path)
        for dependency in parsed:
            key = (dependency.ecosystem, dependency.name.lower(), dependency.version_spec, path)
            dependencies.setdefault(key, dependency)
        if len(dependencies) > MAX_ENTRIES:
            raise ValueError("dependency inventory exceeds 20,000 entries")

    ordered = sorted(
        dependencies.values(),
        key=lambda dep: (dep.ecosystem.lower(), dep.name.lower(), dep.version_spec, dep.manifest),
    )
    return {
        "manifests_analyzed": sorted(recognized),
        "unsupported_manifests": sorted(unsupported),
        "dependency_count": len(ordered),
        "dependencies": [item.as_dict() for item in ordered],
        "network_requests": 0,
        "project_code_executed": False,
        "vulnerability_status": "not_assessed",
        "note": "Inventory only. Advisory matching and version-range evaluation are separate checks.",
    }
