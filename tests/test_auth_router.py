from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from fastapi import HTTPException

from zyron_api.auth import router as auth_module
from zyron_api.auth.rbac import Role
from zyron_api.auth.router import LoginRequest, login


@pytest.mark.asyncio
async def test_login_returns_access_token_for_valid_user(monkeypatch: pytest.MonkeyPatch) -> None:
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

    monkeypatch.setattr(auth_module, "get_user_for_login", get_user)
    monkeypatch.setattr(auth_module, "mark_user_login", mark_login)
    monkeypatch.setattr(auth_module, "verify_password", lambda password, encoded: True)
    monkeypatch.setattr(auth_module, "create_access_token", lambda **kwargs: "signed-token")
    async def issue_refresh(value: UUID):
        assert value == user_id
        return "refresh-token-value-which-is-long-enough"
    monkeypatch.setattr(auth_module, "issue_refresh_token", issue_refresh)

    response = await login(LoginRequest(email="analyst@example.com", password="long-password"))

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
        await login(LoginRequest(email="analyst@example.com", password="wrong-password"))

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
        await login(LoginRequest(email="analyst@example.com", password="wrong-password"))

    assert exc.value.status_code == 401
    assert failures == []
