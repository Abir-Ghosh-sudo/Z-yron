from pathlib import Path

import pytest

from zyron_api.persistence.migrations import discover_migrations


def test_migrations_are_ordered_and_have_sha256_checksums(tmp_path: Path) -> None:
    (tmp_path / "002_users.sql").write_text("SELECT 2;", encoding="utf-8")
    (tmp_path / "001_initial_schema.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "README.md").write_text("not a migration", encoding="utf-8")

    migrations = discover_migrations(tmp_path)

    assert [item[0] for item in migrations] == [
        "001_initial_schema.sql",
        "002_users.sql",
    ]
    assert all(len(checksum) == 64 for _, _, checksum in migrations)


def test_duplicate_migration_versions_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "001_initial_schema.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "001_users.sql").write_text("SELECT 2;", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Duplicate"):
        discover_migrations(tmp_path)

def test_migration_discovery_ignores_unversioned_sql(tmp_path: Path) -> None:
    (tmp_path / "notes.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "001_initial_schema.sql").write_text("SELECT 1;", encoding="utf-8")
    assert [item[0] for item in discover_migrations(tmp_path)] == ["001_initial_schema.sql"]

def test_migration_discovery_requires_three_digit_version(tmp_path: Path) -> None:
    (tmp_path / "1_initial_schema.sql").write_text("SELECT 1;", encoding="utf-8")
    assert discover_migrations(tmp_path) == []

def test_migration_checksum_matches_sha256_content(tmp_path: Path) -> None:
    import hashlib
    sql = "SELECT 42;"
    path = tmp_path / "001_initial_schema.sql"
    path.write_text(sql, encoding="utf-8")
    filename, discovered_path, checksum = discover_migrations(tmp_path)[0]
    assert filename == path.name
    assert discovered_path == path
    assert checksum == hashlib.sha256(sql.encode("utf-8")).hexdigest()

def test_migration_checksum_changes_when_sql_changes(tmp_path: Path) -> None:
    path = tmp_path / "001_initial_schema.sql"
    path.write_text("SELECT 1;", encoding="utf-8")
    first = discover_migrations(tmp_path)[0][2]
    path.write_text("SELECT 2;", encoding="utf-8")
    second = discover_migrations(tmp_path)[0][2]
    assert first != second

def test_migration_discovery_ignores_noncanonical_uppercase_suffix(tmp_path: Path) -> None:
    (tmp_path / "001_initial_schema.SQL").write_text("SELECT 1;", encoding="utf-8")
    assert discover_migrations(tmp_path) == []

def test_migration_discovery_ignores_unsafe_filename(tmp_path: Path) -> None:
    (tmp_path / "001_Add Users.sql").write_text("SELECT 1;", encoding="utf-8")
    assert discover_migrations(tmp_path) == []



def test_project_security_migrations_use_unused_monotonic_versions() -> None:
    root = Path(__file__).resolve().parents[1] / "infra" / "postgres"
    names = {path.name for path in root.glob("*.sql")}
    assert "022_project_ownership.sql" in names
    assert "023_scope_project_binding.sql" in names
    assert "024_immutable_scope_authorization.sql" in names
    assert "006_project_ownership.sql" not in names
    assert "007_scope_project_binding.sql" not in names


def test_immutable_scope_migration_checks_owner_project_and_authorization() -> None:
    root = Path(__file__).resolve().parents[1]
    sql = (root / "infra" / "postgres" / "024_immutable_scope_authorization.sql").read_text(encoding="utf-8")
    assert "BEFORE INSERT OR UPDATE OR DELETE ON scope_snapshots" in sql
    assert "scope snapshots are immutable" in sql
    assert "NEW.snapshot_json ->> 'owner_id' IS DISTINCT FROM NEW.owner_id" in sql
    assert "NEW.snapshot_json ->> 'project_id' IS DISTINCT FROM NEW.project_id::TEXT" in sql
    assert "project_ownership_status" in sql
    assert "authorization_records" in sql


def test_recon_asset_and_scope_permission_migrations_exist_and_enforce_bounds() -> None:
    root = Path(__file__).resolve().parents[1] / "infra" / "postgres"
    names = {path.name for path in root.glob("*.sql")}
    assert "027_scan_asset_graph.sql" in names
    assert "028_scope_discovery_permissions.sql" in names
    asset_sql = (root / "027_scan_asset_graph.sql").read_text(encoding="utf-8")
    scope_sql = (root / "028_scope_discovery_permissions.sql").read_text(encoding="utf-8")
    assert "scan_asset_observations" in asset_sql
    assert "scan_asset_relationships" in asset_sql
    assert "UNIQUE (scan_id, asset_key)" in asset_sql
    assert "allow_certificate_transparency" in scope_sql
    assert "allow_recursive_crawl" in scope_sql
    assert "allowed_service_ports" in scope_sql
