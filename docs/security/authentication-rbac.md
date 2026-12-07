# Authentication and RBAC foundation

## Implemented

- Argon2 password hashing via `pwdlib`.
- Short-lived signed JWT access tokens (15-minute default, 60-minute hard maximum).
- Strict issuer, audience, signature, expiry, not-before and token-purpose validation.
- Server-side role-to-permission mapping; permission claims are not trusted from a token.
- FastAPI dependencies for authenticated routes and permission checks.
- Roles: owner, admin, analyst and viewer.

## Environment

Set `ZYRON_SECRET_KEY` to a cryptographically random value containing at least 32 bytes.
Keep it only in the local secret environment or deployment secret manager. Never commit it,
print it in logs, or paste it into chat. Rotating the signing key invalidates existing access
tokens.

Generate a value locally in PowerShell:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Route usage

```python
from fastapi import APIRouter, Depends
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission

router = APIRouter()

@router.get("/scans")
async def read_scans(
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
):
    return {"requested_by": principal.user_id}
```

## Not production-complete yet

This is an authentication foundation, not a complete account system. Before public deployment,
implement persistent users, email verification, login throttling, account lockout policy,
refresh-token rotation and revocation, password reset, MFA, session/device management, and
security event auditing. Do not expose registration or scan execution endpoints until those
controls and the authorization/scope integration are in place.
