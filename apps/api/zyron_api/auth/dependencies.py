"""FastAPI dependencies for authenticated and permission-gated routes."""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from zyron_api.auth.rbac import Permission, Role, has_permissions
from zyron_api.auth.security import AuthenticationError, decode_access_token

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: Role


async def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    """Resolve the request identity from a validated bearer access token."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = decode_access_token(credentials.credentials)
        return Principal(user_id=str(claims["sub"]), role=Role(str(claims["role"])))
    except (AuthenticationError, ValueError, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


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
