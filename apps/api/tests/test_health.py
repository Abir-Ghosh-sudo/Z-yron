from fastapi.testclient import TestClient

from zyron_api.main import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"



def test_readiness_is_unavailable_when_postgres_is_down(monkeypatch) -> None:
    import zyron_api.main as main_module

    async def unavailable() -> bool:
        return False

    monkeypatch.setattr(main_module, "check_database", unavailable)
    response = client.get("/ready")
    assert response.status_code == 503


def test_readiness_is_available_when_postgres_is_up(monkeypatch) -> None:
    import zyron_api.main as main_module

    async def available() -> bool:
        return True

    monkeypatch.setattr(main_module, "check_database", available)
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["database"] == "ok"
