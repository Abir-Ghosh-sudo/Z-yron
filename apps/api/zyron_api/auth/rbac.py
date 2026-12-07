"""Deterministic role and permission policy.

The LLM/agent layer must never grant permissions. Callers receive permissions only
from this server-side role map after token validation.
"""
from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(StrEnum):
    PROJECT_READ = "project:read"
    PROJECT_WRITE = "project:write"
    SCOPE_READ = "scope:read"
    SCOPE_CREATE = "scope:create"
    SCAN_READ = "scan:read"
    SCAN_CREATE = "scan:create"
    SCAN_CANCEL = "scan:cancel"
    FINDING_READ = "finding:read"
    FINDING_UPDATE = "finding:update"
    USER_MANAGE = "user:manage"
    AUDIT_READ = "audit:read"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(
        {
            Permission.PROJECT_READ,
            Permission.PROJECT_WRITE,
            Permission.SCOPE_READ,
            Permission.SCOPE_CREATE,
            Permission.SCAN_READ,
            Permission.SCAN_CREATE,
            Permission.SCAN_CANCEL,
            Permission.FINDING_READ,
            Permission.FINDING_UPDATE,
            Permission.USER_MANAGE,
            Permission.AUDIT_READ,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.PROJECT_READ,
            Permission.SCOPE_READ,
            Permission.SCOPE_CREATE,
            Permission.SCAN_READ,
            Permission.SCAN_CREATE,
            Permission.SCAN_CANCEL,
            Permission.FINDING_READ,
            Permission.FINDING_UPDATE,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.PROJECT_READ,
            Permission.SCOPE_READ,
            Permission.SCAN_READ,
            Permission.FINDING_READ,
        }
    ),
}


def permissions_for(role: Role) -> frozenset[Permission]:
    """Return the immutable permission set assigned to a role."""
    return ROLE_PERMISSIONS[role]


def has_permissions(role: Role, required: set[Permission] | frozenset[Permission]) -> bool:
    """Return true only when the role contains every requested permission."""
    return required.issubset(permissions_for(role))
