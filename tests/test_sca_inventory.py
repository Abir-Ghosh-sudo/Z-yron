from __future__ import annotations

import json

import pytest

from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sca import analyze_dependency_manifests


def test_inventory_combines_python_npm_cargo_and_go_manifests() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="requirements.txt", content="fastapi>=0.115\nhttpx==0.27.2\n"),
        SourceFile(path="pyproject.toml", content='[project]\ndependencies = ["pydantic>=2.8"]\n[project.optional-dependencies]\ndev = ["pytest>=8"]\n'),
        SourceFile(path="package.json", content=json.dumps({"dependencies": {"next": "^15.0.0"}, "devDependencies": {"vitest": "^2.0.0"}})),
        SourceFile(path="Cargo.lock", content='[[package]]\nname = "serde"\nversion = "1.0.0"\n'),
        SourceFile(path="go.mod", content="module example.test/app\n\nrequire (\n github.com/example/lib v1.2.3\n)\n"),
    ])
    assert result["dependency_count"] == 8
    assert {item["ecosystem"] for item in result["dependencies"]} == {"PyPI", "npm", "crates.io", "Go"}
    assert result["vulnerability_status"] == "not_assessed"
    assert result["network_requests"] == 0
    assert result["project_code_executed"] is False


def test_npm_lock_uses_resolved_versions_not_declared_ranges() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="package-lock.json", content=json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/react": {"version": "19.0.0"},
                "node_modules/@scope/pkg": {"version": "2.1.0"},
            },
        })),
    ])
    assert {(item["name"], item["version_spec"]) for item in result["dependencies"]} == {
        ("react", "19.0.0"), ("@scope/pkg", "2.1.0")
    }


def test_inventory_deduplicates_identical_entries_but_keeps_provenance() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="requirements.txt", content="requests>=2\nrequests>=2\n"),
    ])
    assert result["dependency_count"] == 1
    assert result["dependencies"][0]["manifest"] == "requirements.txt"


def test_invalid_manifest_shapes_fail_closed() -> None:
    with pytest.raises(ValueError):
        analyze_dependency_manifests([
            SourceFile(path="package.json", content='{"dependencies": []}'),
        ])


def test_manifest_count_is_bounded() -> None:
    files = [SourceFile(path=f"unknown-{index}.txt", content="") for index in range(101)]
    with pytest.raises(ValueError, match="between 1 and 100"):
        analyze_dependency_manifests(files)


def test_unsupported_files_are_reported_not_guessed() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="Dockerfile", content="FROM python:3.12"),
    ])
    assert result["dependency_count"] == 0
    assert result["unsupported_manifests"] == ["Dockerfile"]


def test_go_module_paths_are_preserved_and_invalid_paths_rejected() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="go.mod", content="module example.test/app\nrequire github.com/example/lib v1.2.3\n"),
    ])
    assert result["dependency_count"] == 1
    dependency = result["dependencies"][0]
    assert dependency["name"] == "github.com/example/lib"
    assert dependency["version_spec"] == "v1.2.3"

    with pytest.raises(ValueError, match="Go module path is invalid"):
        analyze_dependency_manifests([
            SourceFile(path="go.mod", content="module example.test/app\nrequire ../outside v1.2.3\n"),
        ])


def test_python_requirement_extras_are_parsed_without_losing_name() -> None:
    result = analyze_dependency_manifests([
        SourceFile(path="requirements.txt", content="uvicorn[standard]>=0.30; python_version >= '3.10'\n"),
    ])
    assert result["dependency_count"] == 1
    assert result["dependencies"][0]["name"] == "uvicorn"
    assert result["dependencies"][0]["version_spec"] == ">=0.30"


def test_osv_enrichment_only_accepts_exact_resolved_versions() -> None:
    from zyron_api.security_testing.router import _resolved_version

    assert _resolved_version("==1.2.3") == "1.2.3"
    assert _resolved_version("===2.0.0") == "2.0.0"
    assert _resolved_version("v1.4.2") == "v1.4.2"
    assert _resolved_version("^1.2.3") is None
    assert _resolved_version(">=1.2,<2.0") is None
    assert _resolved_version("*") is None


def test_advisory_version_match_requires_exact_ecosystem_and_package_identity() -> None:
    from zyron_api.vuln_intel.versioning import package_is_affected

    affected = [{
        "ecosystem": "PyPI",
        "name": "sample",
        "versions": ["1.2.3"],
        "ranges": [],
    }]
    assert package_is_affected(
        ecosystem="PyPI", package_name="sample", installed_version="1.2.3",
        affected_packages=affected,
    )
    assert not package_is_affected(
        ecosystem="npm", package_name="sample", installed_version="1.2.3",
        affected_packages=affected,
    )
    assert not package_is_affected(
        ecosystem="PyPI", package_name="other", installed_version="1.2.3",
        affected_packages=affected,
    )
