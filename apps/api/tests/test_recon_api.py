from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException

from zyron_api.auth.dependencies import Principal
from zyron_api.auth.rbac import Role
from zyron_api.policy.scope import AuthorizationDeclaration, AuthorizedTarget, ScopeSnapshot
from zyron_api.scans import recon_router


def _snapshot(*, owner: str = "owner-1", valid: bool = True, modes=("recon",)):
    now = datetime.now(UTC)
    return ScopeSnapshot(
        snapshot_id="scope_recon_api_test_12345",
        owner_id=owner,
        created_at=now,
        authorization=AuthorizationDeclaration(
            authorization_ref="AUTH-RECON-API",
            authorized_by=owner,
            confirmed=True,
            valid_until=now + (timedelta(hours=1) if valid else -timedelta(seconds=1)),
        ),
        targets=(AuthorizedTarget(origin="https://example.test"),),
        allowed_test_categories=modes,
    )


@pytest.mark.asyncio
async def test_recon_api_rejects_missing_or_foreign_scope(monkeypatch):
    async def missing(*args, **kwargs):
        return None

    monkeypatch.setattr(recon_router, "get_scope_snapshot", missing)
    with pytest.raises(HTTPException) as error:
        await recon_router.execute_reconnaissance(
            recon_router.ReconRequest(
                scope_snapshot_id="scope_recon_api_test_12345",
                target_origin="https://example.test",
            ),
            principal=Principal(user_id="owner-1", role=Role.ANALYST),
        )
    assert error.value.status_code == 404


@pytest.mark.asyncio
async def test_recon_api_rejects_expired_scope(monkeypatch):
    async def lookup(*args, **kwargs):
        return _snapshot(valid=False)

    monkeypatch.setattr(recon_router, "get_scope_snapshot", lookup)
    with pytest.raises(HTTPException) as error:
        await recon_router.execute_reconnaissance(
            recon_router.ReconRequest(
                scope_snapshot_id="scope_recon_api_test_12345",
                target_origin="https://example.test",
            ),
            principal=Principal(user_id="owner-1", role=Role.ANALYST),
        )
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_recon_api_rejects_scope_without_recon_permission(monkeypatch):
    async def lookup(*args, **kwargs):
        return _snapshot(modes=("passive",))

    monkeypatch.setattr(recon_router, "get_scope_snapshot", lookup)
    with pytest.raises(HTTPException) as error:
        await recon_router.execute_reconnaissance(
            recon_router.ReconRequest(
                scope_snapshot_id="scope_recon_api_test_12345",
                target_origin="https://example.test",
            ),
            principal=Principal(user_id="owner-1", role=Role.ANALYST),
        )
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_recon_api_rejects_out_of_scope_origin(monkeypatch):
    async def lookup(*args, **kwargs):
        return _snapshot()

    monkeypatch.setattr(recon_router, "get_scope_snapshot", lookup)
    with pytest.raises(HTTPException) as error:
        await recon_router.execute_reconnaissance(
            recon_router.ReconRequest(
                scope_snapshot_id="scope_recon_api_test_12345",
                target_origin="https://outside.test",
            ),
            principal=Principal(user_id="owner-1", role=Role.ANALYST),
        )
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_recon_api_normalizes_probe_failure_without_leaking_details(monkeypatch):
    async def lookup(*args, **kwargs):
        return _snapshot()

    async def fail(*args, **kwargs):
        raise OSError("internal resolver detail")

    monkeypatch.setattr(recon_router, "get_scope_snapshot", lookup)
    monkeypatch.setattr(recon_router, "run_recon", fail)
    with pytest.raises(HTTPException) as error:
        await recon_router.execute_reconnaissance(
            recon_router.ReconRequest(
                scope_snapshot_id="scope_recon_api_test_12345",
                target_origin="https://example.test",
            ),
            principal=Principal(user_id="owner-1", role=Role.ANALYST),
        )
    assert error.value.status_code == 502
    assert "internal resolver detail" not in str(error.value.detail)
