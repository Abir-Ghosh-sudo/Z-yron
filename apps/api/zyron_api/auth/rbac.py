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
    AGENT_READ = "agent:read"
    AGENT_MANAGE = "agent:manage"
    USER_MANAGE = "user:manage"
    AUDIT_READ = "audit:read"
    KNOWLEDGE_READ = "knowledge:read"
    KNOWLEDGE_WRITE = "knowledge:write"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(Permission),
    Role.ANALYST: frozenset({
        Permission.PROJECT_READ, Permission.SCOPE_READ, Permission.SCOPE_CREATE,
        Permission.SCAN_READ, Permission.SCAN_CREATE, Permission.SCAN_CANCEL,
        Permission.FINDING_READ, Permission.FINDING_UPDATE,
        Permission.AGENT_READ, Permission.AGENT_MANAGE,
        Permission.KNOWLEDGE_READ, Permission.KNOWLEDGE_WRITE,
    }),
    Role.VIEWER: frozenset({
        Permission.PROJECT_READ, Permission.SCOPE_READ, Permission.SCAN_READ,
        Permission.FINDING_READ, Permission.AGENT_READ, Permission.KNOWLEDGE_READ,
    }),
}


def permissions_for(role: Role) -> frozenset[Permission]:
    """Return the immutable permission set assigned to a role."""
    return ROLE_PERMISSIONS[role]


def has_permissions(role: Role, required: set[Permission] | frozenset[Permission]) -> bool:
    """Return true only when the role contains every requested permission."""
    return required.issubset(permissions_for(role))
