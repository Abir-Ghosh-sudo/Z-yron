import pytest

from zyron_api.config import validate_runtime_configuration


def test_runtime_config_rejects_missing_signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("ZYRON_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="32 bytes"):
        validate_runtime_configuration()


def test_runtime_config_rejects_template_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "replace-with-a-long-random-secret-value")
    with pytest.raises(RuntimeError, match="placeholder"):
        validate_runtime_configuration()


def test_runtime_config_accepts_a_strong_development_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "a-strong-development-only-secret-value-123")
    validate_runtime_configuration()


def test_production_requires_database_and_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "a-strong-production-secret-value-123456")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    with pytest.raises(RuntimeError, match="DATABASE_URL, REDIS_URL"):
        validate_runtime_configuration()

def test_test_environment_skips_deployment_secret_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("ZYRON_SECRET_KEY", raising=False)
    validate_runtime_configuration()

def test_production_requires_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "production-secret-value-with-over-32-bytes")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        validate_runtime_configuration()

def test_production_requires_redis_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "production-secret-value-with-over-32-bytes")
    monkeypatch.setenv("DATABASE_URL", "postgresql://localhost/zyron")
    monkeypatch.delenv("REDIS_URL", raising=False)
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_runtime_configuration()

def test_production_accepts_complete_required_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "production-secret-value-with-over-32-bytes")
    monkeypatch.setenv("DATABASE_URL", "postgresql://localhost/zyron")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    validate_runtime_configuration()

def test_runtime_config_counts_utf8_secret_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "é" * 16)
    validate_runtime_configuration()

def test_runtime_config_rejects_case_insensitive_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ZYRON_SECRET_KEY", "CHANGE-ME-this-is-a-placeholder-secret-value")
    with pytest.raises(RuntimeError, match="placeholder"):
        validate_runtime_configuration()
