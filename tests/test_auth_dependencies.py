from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from zyron_api.auth import dependencies


USER_ID = UUID("00000000-0000-0000-0000-000000000123")


@pytest.fixture
def credentials() -> HTTPAuthorizationCredentials:
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials="signed-token")


@pytest.mark.asyncio
async def test_principal_uses_database_role_not_stale_token_claim(monkeypatch, credentials):
    async def decode(_token):
        return {"sub": str(USER_ID), "role": "owner"}

    async def load_user(user_id):
        assert user_id == USER_ID
        return {"user_id": USER_ID, "role": "viewer", "is_active": True}

    monkeypatch.setattr(dependencies, "decode_access_token", decode)
    monkeypatch.setattr(dependencies, "get_user_by_id", load_user)

    principal = await dependencies.get_current_principal(credentials)
    assert principal.user_id == str(USER_ID)
    assert principal.role.value == "viewer"


@pytest.mark.asyncio
async def test_principal_rejects_deactivated_account(monkeypatch, credentials):
    async def decode(_token):
        return {"sub": str(USER_ID), "role": "owner"}

    async def load_user(_user_id):
        return {"user_id": USER_ID, "role": "owner", "is_active": False}

    monkeypatch.setattr(dependencies, "decode_access_token", decode)
    monkeypatch.setattr(dependencies, "get_user_by_id", load_user)

    with pytest.raises(HTTPException) as exc:
        await dependencies.get_current_principal(credentials)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_principal_rejects_missing_account(monkeypatch, credentials):
    async def decode(_token):
        return {"sub": str(USER_ID), "role": "owner"}

    async def load_user(_user_id):
        return None

    monkeypatch.setattr(dependencies, "decode_access_token", decode)
    monkeypatch.setattr(dependencies, "get_user_by_id", load_user)

    with pytest.raises(HTTPException) as exc:
        await dependencies.get_current_principal(credentials)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_principal_rejects_non_uuid_subject(monkeypatch, credentials):
    monkeypatch.setattr(
        dependencies, "decode_access_token",
        lambda _token: {"sub": "not-a-uuid", "role": "owner"},
    )
    with pytest.raises(HTTPException) as exc:
        await dependencies.get_current_principal(credentials)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_principal_fails_closed_when_database_is_unavailable(monkeypatch, credentials):
    from zyron_api.persistence.postgres import DatabaseNotConfigured

    async def decode(_token):
        return {"sub": str(USER_ID), "role": "owner"}

    async def load_user(_user_id):
        raise DatabaseNotConfigured("missing")

    monkeypatch.setattr(dependencies, "decode_access_token", decode)
    monkeypatch.setattr(dependencies, "get_user_by_id", load_user)

    with pytest.raises(HTTPException) as exc:
        await dependencies.get_current_principal(credentials)
    assert exc.value.status_code == 503
