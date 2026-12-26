from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi import HTTPException

from zyron_api.auth.dependencies import Principal
from zyron_api.auth.rbac import Role
from zyron_api.policy.scope import ScopeRequest
from zyron_api.projects.models import OwnershipChallengeRequest
from zyron_api.projects.ownership import token_digest
from zyron_api.projects import router as projects_router
from zyron_api.scopes import router as scopes_router


@pytest.mark.asyncio
async def test_github_ownership_challenge_persists_only_token_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    project_id = uuid4()
    owner_id = str(uuid4())
    stored: dict[str, object] = {}

    async def fake_get_project(*, project_id, owner_id):
        return {
            "project_id": project_id,
            "owner_id": owner_id,
            "kind": "github",
            "repository_url": "https://github.com/acme/service",
            "targets": [],
        }

    async def fake_create_challenge(**kwargs):
        stored.update(kwargs)
        return {"challenge_id": uuid4(), "expires_at": kwargs["expires_at"]}

    monkeypatch.setattr(projects_router, "get_project", fake_get_project)
    monkeypatch.setattr(projects_router, "create_ownership_challenge", fake_create_challenge)

    response = await projects_router.create_project_ownership_challenge(
        project_id,
        OwnershipChallengeRequest(method="github_file"),
        Principal(user_id=owner_id, role=Role.OWNER),
    )

    assert response.token
    assert stored["token_sha256"] == token_digest(response.token)
    assert stored["token_sha256"] != response.token
    assert stored["owner_id"] == owner_id


@pytest.mark.asyncio
async def test_scope_creation_rejects_authorization_not_matching_project(monkeypatch: pytest.MonkeyPatch) -> None:
    project_id = uuid4()
    owner_id = str(uuid4())
    valid_until = datetime.now(UTC) + timedelta(hours=1)

    async def fake_get_project(*, project_id, owner_id):
        return {
            "project_id": project_id,
            "owner_id": owner_id,
            "ownership_status": "verified",
            "authorization_status": "attested",
            "authorization_ref": "AUTH-EXPECTED",
            "authorized_by": "project-owner",
            "authorization_valid_until": valid_until,
            "targets": [{"origin": "https://example.test", "allow_subdomains": False}],
        }

    async def fail_if_saved(*args, **kwargs):
        raise AssertionError("A mismatched authorization must never be persisted")

    monkeypatch.setattr(scopes_router, "get_project", fake_get_project)
    monkeypatch.setattr(scopes_router, "save_scope_snapshot", fail_if_saved)

    payload = ScopeRequest(
        project_id=project_id,
        authorization={
            "authorization_ref": "AUTH-EXPECTED",
            "authorized_by": "different-actor",
            "confirmed": True,
            "valid_until": valid_until,
        },
        targets=[{"origin": "https://example.test"}],
        allowed_test_categories=["passive"],
    )
    with pytest.raises(HTTPException) as error:
        await scopes_router.create_assessment_scope(
            payload, Principal(user_id=owner_id, role=Role.OWNER)
        )
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_scope_creation_rejects_subdomain_permission_escalation(monkeypatch: pytest.MonkeyPatch) -> None:
    project_id = uuid4()
    owner_id = str(uuid4())
    valid_until = datetime.now(UTC) + timedelta(hours=1)

    async def fake_get_project(*, project_id, owner_id):
        return {
            "project_id": project_id,
            "owner_id": owner_id,
            "ownership_status": "verified",
            "authorization_status": "attested",
            "authorization_ref": "AUTH-EXPECTED",
            "authorized_by": "project-owner",
            "authorization_valid_until": valid_until,
            "targets": [{"origin": "https://example.test", "allow_subdomains": False}],
        }

    async def fail_if_saved(*args, **kwargs):
        raise AssertionError("A scope that expands subdomain access must never be persisted")

    monkeypatch.setattr(scopes_router, "get_project", fake_get_project)
    monkeypatch.setattr(scopes_router, "save_scope_snapshot", fail_if_saved)

    payload = ScopeRequest(
        project_id=project_id,
        authorization={
            "authorization_ref": "AUTH-EXPECTED",
            "authorized_by": "project-owner",
            "confirmed": True,
            "valid_until": valid_until,
        },
        targets=[{"origin": "https://example.test", "allow_subdomains": True}],
        allowed_test_categories=["passive"],
    )
    with pytest.raises(HTTPException) as error:
        await scopes_router.create_assessment_scope(
            payload, Principal(user_id=owner_id, role=Role.OWNER)
        )
    assert error.value.status_code == 403
