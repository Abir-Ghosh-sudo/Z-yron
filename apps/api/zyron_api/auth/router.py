"""Database-backed login endpoint.

Public registration is intentionally absent. Apply gateway/IP rate limiting before
exposing this endpoint to the public internet.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.rbac import Role
from zyron_api.auth.security import create_access_token, verify_password
from zyron_api.persistence.users import (
    get_user_for_login,
    mark_user_login,
    record_failed_login,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 900
    user_id: str
    display_name: str
    role: Role


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest) -> LoginResponse:
    """Authenticate an active account and issue a short-lived access token."""
    try:
        user = await get_user_for_login(payload.email)
    except ValueError:
        user = None

    # Keep the response identical for unknown, disabled, locked and incorrect-password accounts.
    invalid_credentials = user is None or not user["is_active"]
    if user is not None and user["is_active"]:
        is_locked = (
            user["locked_until"] is not None
            and user["locked_until"] > datetime.now(UTC)
        )
        password_matches = verify_password(payload.password, user["password_hash"])
        if not is_locked and not password_matches:
            await record_failed_login(user["user_id"])
        invalid_credentials = is_locked or not password_matches

    if invalid_credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    role = Role(user["role"])
    user_id = user["user_id"]
    await mark_user_login(user_id)
    token = create_access_token(
        user_id=str(user_id),
        role=role,
        expires_in=timedelta(minutes=15),
    )
    return LoginResponse(
        access_token=token,
        expires_in=900,
        user_id=str(user_id),
        display_name=user["display_name"],
        role=role,
    )
