"""FastAPI dependencies for database-authoritative identity and permissions."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

import psycopg
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from zyron_api.auth.rbac import Permission, Role, has_permissions
from zyron_api.auth.security import AuthenticationError, decode_access_token
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.users import get_user_by_id

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: Role


async def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    """Validate the JWT, then load active status and role from PostgreSQL.

    The token's role claim is intentionally not authoritative: role changes and
    account deactivation take effect on the next authenticated request.
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = decode_access_token(credentials.credentials)
        user_id = UUID(str(claims["sub"]))
    except (AuthenticationError, ValueError, RuntimeError, KeyError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    try:
        user = await get_user_by_id(user_id)
    except (DatabaseNotConfigured, psycopg.Error):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication identity store is unavailable",
        ) from None

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is unavailable",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        role = Role(user["role"])
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account role is invalid",
        ) from None
    return Principal(user_id=str(user_id), role=role)


def require_permissions(*required: Permission) -> Callable[..., Principal]:
    """Build a route dependency that requires all listed permissions."""
    if not required:
        raise ValueError("At least one permission must be specified")

    async def dependency(
        principal: Principal = Depends(get_current_principal),
    ) -> Principal:
        if not has_permissions(principal.role, frozenset(required)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return principal

    return dependency
