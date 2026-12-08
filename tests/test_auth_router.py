from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from zyron_api.auth import router as auth_module
from zyron_api.auth.rbac import Role
from zyron_api.auth.router import LoginRequest, login


def make_request() -> Request:
    return Request({
        "type": "http",
        "method": "POST",
        "path": "/",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
        "scheme": "http",
        "query_string": b"",
    })


@pytest.fixture(autouse=True)
def bypass_external_auth_services(monkeypatch: pytest.MonkeyPatch):
    async def noop(*args, **kwargs):
        return None

    monkeypatch.setattr(auth_module, "enforce_auth_rate_limit", noop)
    monkeypatch.setattr(auth_module, "record_audit_event", noop)


@pytest.mark.asyncio
async def test_login_returns_token_pair_for_valid_user(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id = UUID("00000000-0000-0000-0000-000000000123")
    user = {
        "user_id": user_id,
        "email": "analyst@example.com",
        "display_name": "Analyst",
        "password_hash": "argon-hash",
        "role": Role.ANALYST.value,
        "is_active": True,
        "locked_until": None,
    }
    calls: list[str] = []

    async def get_user(email: str):
        assert email == "analyst@example.com"
        return user

    async def mark_login(value: UUID):
        assert value == user_id
        calls.append("login")

    async def issue_refresh(value: UUID):
        assert value == user_id
        return "refresh-token-value-which-is-long-enough"

    monkeypatch.setattr(auth_module, "get_user_for_login", get_user)
    monkeypatch.setattr(auth_module, "mark_user_login", mark_login)
    monkeypatch.setattr(auth_module, "verify_password", lambda password, encoded: True)
    monkeypatch.setattr(auth_module, "create_access_token", lambda **kwargs: "signed-token")
    monkeypatch.setattr(auth_module, "issue_refresh_token", issue_refresh)

    response = await login(
        LoginRequest(email="analyst@example.com", password="long-password"), make_request()
    )
    assert response.access_token == "signed-token"
    assert response.refresh_token == "refresh-token-value-which-is-long-enough"
    assert response.role == Role.ANALYST
    assert response.user_id == str(user_id)
    assert calls == ["login"]


@pytest.mark.asyncio
async def test_bad_password_records_failed_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    user = {
        "user_id": UUID("00000000-0000-0000-0000-000000000123"),
        "email": "analyst@example.com",
        "display_name": "Analyst",
        "password_hash": "argon-hash",
        "role": Role.ANALYST.value,
        "is_active": True,
        "locked_until": None,
    }
    failures: list[UUID] = []

    async def get_user(email: str):
        return user

    async def record_failure(value: UUID):
        failures.append(value)

    monkeypatch.setattr(auth_module, "get_user_for_login", get_user)
    monkeypatch.setattr(auth_module, "record_failed_login", record_failure)
    monkeypatch.setattr(auth_module, "verify_password", lambda password, encoded: False)

    with pytest.raises(HTTPException) as exc:
        await login(
            LoginRequest(email="analyst@example.com", password="wrong-password"), make_request()
        )
    assert exc.value.status_code == 401
    assert failures == [user["user_id"]]


@pytest.mark.asyncio
async def test_active_lock_does_not_extend_on_each_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    user = {
        "user_id": UUID("00000000-0000-0000-0000-000000000123"),
        "email": "analyst@example.com",
        "display_name": "Analyst",
        "password_hash": "argon-hash",
        "role": Role.ANALYST.value,
        "is_active": True,
        "locked_until": datetime.now(UTC) + timedelta(minutes=10),
    }
    failures: list[UUID] = []

    async def get_user(email: str):
        return user

    async def record_failure(value: UUID):
        failures.append(value)

    monkeypatch.setattr(auth_module, "get_user_for_login", get_user)
    monkeypatch.setattr(auth_module, "record_failed_login", record_failure)
    monkeypatch.setattr(auth_module, "verify_password", lambda password, encoded: False)

    with pytest.raises(HTTPException) as exc:
        await login(
            LoginRequest(email="analyst@example.com", password="wrong-password"), make_request()
        )
    assert exc.value.status_code == 401
    assert failures == []


@pytest.mark.asyncio
async def test_refresh_rotates_token_and_returns_new_pair(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id = UUID("00000000-0000-0000-0000-000000000123")

    async def rotate(value: str):
        assert value == "old-refresh-token-value-which-is-long-enough"
        return user_id, "new-refresh-token-value-which-is-long-enough"

    async def get_user(value: UUID):
        assert value == user_id
        return {"user_id": user_id, "display_name": "Analyst", "role": "analyst", "is_active": True}

    monkeypatch.setattr(auth_module, "rotate_refresh_token", rotate)
    monkeypatch.setattr(auth_module, "create_access_token", lambda **kwargs: "new-access-token")
    monkeypatch.setattr(auth_module, "get_user_by_id", get_user)
    response = await auth_module.refresh(
        auth_module.RefreshRequest(
            refresh_token="old-refresh-token-value-which-is-long-enough"
        ),
        make_request(),
    )
    assert response.access_token == "new-access-token"
    assert response.refresh_token == "new-refresh-token-value-which-is-long-enough"


@pytest.mark.asyncio
async def test_refresh_rejects_reused_or_invalid_token(monkeypatch: pytest.MonkeyPatch) -> None:
    async def rotate(value: str):
        raise auth_module.InvalidRefreshToken("reuse")

    monkeypatch.setattr(auth_module, "rotate_refresh_token", rotate)
    with pytest.raises(HTTPException) as exc:
        await auth_module.refresh(
            auth_module.RefreshRequest(
                refresh_token="old-refresh-token-value-which-is-long-enough"
            ),
            make_request(),
        )
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_logout_revokes_refresh_token_family(monkeypatch: pytest.MonkeyPatch) -> None:
    revoked: list[str] = []

    async def revoke(value: str):
        revoked.append(value)

    monkeypatch.setattr(auth_module, "revoke_refresh_token", revoke)
    await auth_module.logout(
        auth_module.LogoutRequest(
            refresh_token="refresh-token-value-which-is-long-enough"
        ),
        make_request(),
    )
    assert revoked == ["refresh-token-value-which-is-long-enough"]
