from datetime import UTC, datetime, timedelta

import pytest

from zyron_api.auth.rbac import Permission, Role, has_permissions, permissions_for
from zyron_api.auth.security import (
    AuthenticationError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hash_verifies_and_is_not_plaintext() -> None:
    password = "correct-horse-battery-staple"
    encoded = hash_password(password)

    assert encoded != password
    assert verify_password(password, encoded)
    assert not verify_password("incorrect-password", encoded)


def test_password_minimum_length_is_enforced() -> None:
    with pytest.raises(ValueError):
        hash_password("short")


def test_access_token_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZYRON_SECRET_KEY", "x" * 48)
    token = create_access_token(user_id="user-123", role=Role.ANALYST)

    claims = decode_access_token(token)

    assert claims["sub"] == "user-123"
    assert claims["role"] == Role.ANALYST.value
    assert claims["token_use"] == "access"


def test_expired_token_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZYRON_SECRET_KEY", "x" * 48)
    issued_at = datetime(2020, 1, 1, tzinfo=UTC)
    token = create_access_token(
        user_id="user-123",
        role=Role.VIEWER,
        expires_in=timedelta(minutes=1),
        now=issued_at,
    )

    with pytest.raises(AuthenticationError):
        decode_access_token(token)


def test_invalid_signing_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZYRON_SECRET_KEY", "too-short")
    with pytest.raises(RuntimeError):
        create_access_token(user_id="user-123", role=Role.VIEWER)


def test_viewer_cannot_create_scans() -> None:
    assert not has_permissions(Role.VIEWER, {Permission.SCAN_CREATE})
    assert Permission.SCAN_CREATE not in permissions_for(Role.VIEWER)


def test_analyst_can_create_scans_but_cannot_manage_users() -> None:
    assert has_permissions(Role.ANALYST, {Permission.SCAN_CREATE, Permission.SCOPE_CREATE})
    assert not has_permissions(Role.ANALYST, {Permission.USER_MANAGE})


def test_owner_has_all_permissions() -> None:
    assert permissions_for(Role.OWNER) == frozenset(Permission)
