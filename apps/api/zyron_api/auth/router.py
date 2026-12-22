"""Database-backed authentication endpoints."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.rbac import Role
from zyron_api.auth.rate_limit import enforce_auth_rate_limit
from zyron_api.auth.security import (
    burn_password_verification,
    create_access_token,
    verify_password,
)
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.refresh_tokens import (
    InvalidRefreshToken,
    issue_refresh_token,
    revoke_refresh_token,
    rotate_refresh_token,
)
from zyron_api.persistence.users import (
    get_user_by_id,
    get_user_for_login,
    mark_user_login,
    record_failed_login,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=32, max_length=512)


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=32, max_length=512)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 900
    refresh_expires_in: int = 30 * 24 * 60 * 60
    user_id: str
    display_name: str
    role: Role


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 900
    refresh_expires_in: int = 30 * 24 * 60 * 60


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest, request: Request) -> TokenResponse:
    """Authenticate an active account and issue access and refresh tokens."""
    await enforce_auth_rate_limit(request, limit=10)
    try:
        user = await get_user_for_login(payload.email)
    except ValueError:
        user = None

    if user is None or not user["is_active"]:
        burn_password_verification(payload.password)
        invalid_credentials = True
    else:
        is_locked = user["locked_until"] is not None and user["locked_until"] > datetime.now(UTC)
        password_matches = verify_password(payload.password, user["password_hash"])
        if not is_locked and not password_matches:
            await record_failed_login(user["user_id"])
        invalid_credentials = is_locked or not password_matches

    if invalid_credentials:
        await record_audit_event(
            actor_id="anonymous",
            action="auth.login",
            resource_type="session",
            resource_id="unknown",
            outcome="denied",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    role = Role(user["role"])
    user_id = user["user_id"]
    await mark_user_login(user_id)
    access_token = create_access_token(
        user_id=str(user_id), role=role, expires_in=timedelta(minutes=15)
    )
    refresh_token = await issue_refresh_token(user_id)
    await record_audit_event(
        actor_id=str(user_id),
        action="auth.login",
        resource_type="session",
        resource_id=str(user_id),
        outcome="allowed",
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        user_id=str(user_id),
        display_name=user["display_name"],
        role=role,
    )


@router.post("/refresh", response_model=RefreshResponse)
async def refresh(payload: RefreshRequest, request: Request) -> RefreshResponse:
    """Rotate a one-time refresh token and return a new token pair."""
    await enforce_auth_rate_limit(request, limit=30)
    try:
        user_id, new_refresh_token = await rotate_refresh_token(payload.refresh_token)
    except InvalidRefreshToken:
        await record_audit_event(
            actor_id="anonymous",
            action="auth.refresh",
            resource_type="session",
            resource_id="unknown",
            outcome="denied",
            details={"reason": "invalid_or_reused_token"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        ) from None

    user = await get_user_by_id(user_id)
    if user is None or not user["is_active"]:
        await revoke_refresh_token(new_refresh_token)
        await record_audit_event(
            actor_id=str(user_id),
            action="auth.refresh",
            resource_type="session",
            resource_id=str(user_id),
            outcome="denied",
            details={"reason": "account_unavailable"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account unavailable"
        )

    access_token = create_access_token(
        user_id=str(user_id),
        role=Role(user["role"]),
        expires_in=timedelta(minutes=15),
    )
    await record_audit_event(
        actor_id=str(user_id),
        action="auth.refresh",
        resource_type="session",
        resource_id=str(user_id),
        outcome="allowed",
    )
    return RefreshResponse(access_token=access_token, refresh_token=new_refresh_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(payload: LogoutRequest, request: Request) -> None:
    """Revoke the supplied refresh-token family; access tokens expire naturally."""
    await enforce_auth_rate_limit(request, limit=30)
    try:
        await revoke_refresh_token(payload.refresh_token)
    except InvalidRefreshToken:
        # Idempotent logout: unknown tokens are treated as already logged out.
        pass
    await record_audit_event(
        actor_id="anonymous",
        action="auth.logout",
        resource_type="session",
        resource_id="refresh-token-family",
        outcome="completed",
    )
