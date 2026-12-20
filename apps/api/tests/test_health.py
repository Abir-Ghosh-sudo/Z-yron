from fastapi.testclient import TestClient

from zyron_api.main import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_health_includes_security_headers() -> None:
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"]


def test_readiness_is_unavailable_when_postgres_is_down(monkeypatch) -> None:
    import zyron_api.main as main_module

    async def unavailable() -> bool:
        return False

    async def available() -> bool:
        return True

    monkeypatch.setattr(main_module, "check_database", unavailable)
    monkeypatch.setattr(main_module, "check_redis", available)
    response = client.get("/ready")
    assert response.status_code == 503
    assert "PostgreSQL" in response.json()["detail"]


def test_readiness_is_unavailable_when_redis_is_down(monkeypatch) -> None:
    import zyron_api.main as main_module

    async def available() -> bool:
        return True

    async def unavailable() -> bool:
        return False

    monkeypatch.setattr(main_module, "check_database", available)
    monkeypatch.setattr(main_module, "check_redis", unavailable)
    response = client.get("/ready")
    assert response.status_code == 503
    assert "Redis" in response.json()["detail"]


def test_readiness_requires_both_stateful_dependencies(monkeypatch) -> None:
    import zyron_api.main as main_module

    async def available() -> bool:
        return True

    monkeypatch.setattr(main_module, "check_database", available)
    monkeypatch.setattr(main_module, "check_redis", available)
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok", "redis": "ok"}
