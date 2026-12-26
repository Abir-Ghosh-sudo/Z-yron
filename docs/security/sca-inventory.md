# Software composition analysis (SCA) inventory

Z-yron now has an offline, bounded dependency-inventory primitive for these manifests:

- Python: `requirements.txt`, `pyproject.toml` (including optional dependencies)
- JavaScript: `package.json`, npm `package-lock.json`
- Rust: `Cargo.lock`
- Go: `go.mod`

The parser reads manifest text only. It never imports or executes project code, contacts package registries, installs packages, or treats an inventory result as a vulnerability finding. Resolved versions from npm/Cargo lockfiles are retained separately from declared version ranges.

## API

`POST /api/v1/projects/{project_id}/dependency-analysis` accepts the same bounded source-file envelope used by source analysis. It requires the authenticated project owner, `scan:create` permission, an attested project authorization and an unexpired authorization window. The operation is audited and performs no outbound requests.

## Trust and coverage limits

- Every item retains ecosystem, package name, declared/resolved version, and source manifest.
- Unknown manifest formats are listed as unsupported rather than guessed.
- Input is bounded to 100 files, 2 MB total text and 20,000 dependency entries.
- This phase provides inventory, not a full lockfile resolver, transitive graph normalizer, license-policy engine, or vulnerability verdict.
- OSV/NVD matching must be performed by the existing provenance-aware vulnerability-intelligence layer with ecosystem-specific version-range evaluation. A package name match alone is not proof of an affected version.
- SAST results remain static indicators and DAST remains limited to the explicitly implemented safe HTTP checks. Neither scanner catalogue labels nor inventory records imply complete technique coverage.

## Validation

Run:

```bash
uv run --frozen pytest -q tests/test_sca_inventory.py
uv run --frozen ruff check apps/api/zyron_api/security_testing/sca.py tests/test_sca_inventory.py
```
