import pytest

from zyron_api.persistence.postgres import DatabaseNotConfigured, _database_url


def test_database_url_requires_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(DatabaseNotConfigured):
        _database_url()


def test_database_url_strips_surrounding_whitespace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "  postgresql://db.example/zyron  ")
    assert _database_url() == "postgresql://db.example/zyron"


def test_database_url_accepts_native_psycopg_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://db.example/zyron")
    assert _database_url() == "postgresql://db.example/zyron"


def test_database_url_normalizes_driver_qualified_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://db.example/zyron")
    assert _database_url() == "postgresql://db.example/zyron"


def test_database_url_preserves_connection_query_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://db.example/zyron?sslmode=require")
    assert _database_url() == "postgresql://db.example/zyron?sslmode=require"


def test_database_url_does_not_rewrite_unrelated_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgres://db.example/zyron")
    assert _database_url() == "postgres://db.example/zyron"
