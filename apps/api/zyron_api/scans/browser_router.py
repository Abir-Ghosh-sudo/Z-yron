"""Authenticated browser assessment API with immutable-scope enforcement."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.policy.scope import ScopeError, enforce_scope
from zyron_api.scans.browser_agent import run_browser_assessment

router = APIRouter(prefix="/api/v1/browser", tags=["browser-assessment"])


class LoginConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username_selector: str = Field(min_length=1, max_length=256)
    password_selector: str = Field(min_length=1, max_length=256)
    submit_selector: str = Field(min_length=1, max_length=256)
    success_selector: str | None = Field(default=None, max_length=256)
    username: str = Field(min_length=1, max_length=512)
    password: SecretStr


class ReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=8, max_length=2048)
    method: Literal["GET", "HEAD", "OPTIONS"] = "GET"
    query_changes: dict[str, str | None] = Field(default_factory=dict, max_length=12)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)


class BrowserAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str = Field(min_length=10, max_length=80)
    target_origin: str = Field(min_length=8, max_length=2048)
    max_pages: int = Field(default=8, ge=1, le=10)
    timeout_ms: int = Field(default=15_000, ge=3_000, le=30_000)
    login: LoginConfiguration | None = None
    replay_requests: list[ReplayRequest] = Field(default_factory=list, max_length=10)


@router.post("/assess")
async def assess_browser_application(
    payload: BrowserAssessmentRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Crawl a scoped application and optionally perform a user-supplied login flow."""
    try:
        snapshot = await get_scope_snapshot(
            payload.scope_snapshot_id, owner_id=principal.user_id,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scope persistence is unavailable") from None
    if snapshot is None or snapshot.owner_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Owned authorized scope not found")
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Scope authorization has expired")
    if not ({"browser", "authenticated_testing"} & set(snapshot.allowed_test_categories)):
        raise HTTPException(
            status_code=403,
            detail="Browser assessment is not authorized by this immutable scope",
        )
    if payload.login is not None and "staging" not in snapshot.allowed_test_categories:
        raise HTTPException(
            status_code=403,
            detail="Credentialed browser testing requires an explicitly authorized staging scope",
        )
    try:
        enforce_scope(payload.target_origin, snapshot)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None

    login = None
    if payload.login is not None:
        login = {
            "username_selector": payload.login.username_selector,
            "password_selector": payload.login.password_selector,
            "submit_selector": payload.login.submit_selector,
            "username": payload.login.username,
            "password": payload.login.password.get_secret_value(),
        }
        if payload.login.success_selector:
            login["success_selector"] = payload.login.success_selector
    try:
        return await run_browser_assessment(
            payload.target_origin,
            scope_snapshot=snapshot,
            max_pages=payload.max_pages,
            timeout_ms=payload.timeout_ms,
            login=login,
            replay_requests=[item.model_dump() for item in payload.replay_requests],
        )
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Browser runtime unavailable") from None
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Browser assessment failed: {type(exc).__name__}",
        ) from None
