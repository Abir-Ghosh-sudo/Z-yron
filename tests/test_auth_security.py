from datetime import UTC, datetime, timedelta

import jwt
import pytest

from zyron_api.auth.rbac import Role
from zyron_api.auth.security import AuthenticationError, create_access_token, decode_access_token, hash_password, verify_password


@pytest.fixture(autouse=True)
def signing_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZYRON_SECRET_KEY", "unit-test-signing-secret-at-least-32-bytes-long")


def test_password_hash_uses_argon2id() -> None:
    assert hash_password("correct-horse-battery-staple").startswith("$argon2id$")


def test_password_hash_is_salted() -> None:
    assert hash_password("correct-horse-battery-staple") != hash_password("correct-horse-battery-staple")


def test_password_verification_accepts_correct_password() -> None:
    encoded = hash_password("correct-horse-battery-staple")
    assert verify_password("correct-horse-battery-staple", encoded)


def test_password_verification_rejects_wrong_password() -> None:
    encoded = hash_password("correct-horse-battery-staple")
    assert not verify_password("incorrect-password", encoded)


@pytest.mark.parametrize(("password", "encoded"), [("", "hash"), ("password", "")])
def test_password_verification_rejects_empty_values(password: str, encoded: str) -> None:
    assert not verify_password(password, encoded)


def test_password_hash_rejects_short_password() -> None:
    with pytest.raises(ValueError, match="12 characters"):
        hash_password("short")


def test_password_hash_rejects_oversized_password() -> None:
    with pytest.raises(ValueError, match="too long"):
        hash_password("x" * 1025)

def test_access_token_contains_expected_identity_claims() -> None:
    token = create_access_token(user_id="user-123", role=Role.VIEWER)
    claims = decode_access_token(token)
    assert claims["sub"] == "user-123"
    assert claims["role"] == Role.VIEWER.value
    assert claims["token_use"] == "access"

def test_access_token_has_fifteen_minute_default_lifetime() -> None:
    now = datetime(2026, 12, 20, tzinfo=UTC)
    token = create_access_token(user_id="user-123", role=Role.VIEWER, now=now)
    claims = jwt.decode(
        token,
        "unit-test-signing-secret-at-least-32-bytes-long",
        algorithms=["HS256"],
        audience="zyron-client",
        issuer="zyron-api",
        options={"verify_exp": False, "verify_nbf": False},
    )
    assert claims["exp"] - claims["iat"] == 900

def test_access_token_rejects_empty_subject() -> None:
    with pytest.raises(ValueError, match="user_id"):
        create_access_token(user_id=" ", role=Role.VIEWER)

def test_access_token_rejects_subject_over_limit() -> None:
    with pytest.raises(ValueError, match="user_id"):
        create_access_token(user_id="u" * 201, role=Role.VIEWER)

def test_access_token_rejects_zero_lifetime() -> None:
    with pytest.raises(ValueError, match="lifetime"):
        create_access_token(user_id="user-123", role=Role.VIEWER, expires_in=timedelta(0))

def test_access_token_rejects_lifetime_over_one_hour() -> None:
    with pytest.raises(ValueError, match="lifetime"):
        create_access_token(user_id="user-123", role=Role.VIEWER, expires_in=timedelta(hours=2))

def test_decode_rejects_expired_access_token() -> None:
    old = datetime.now(UTC) - timedelta(hours=2)
    token = create_access_token(user_id="user-123", role=Role.VIEWER, now=old)
    with pytest.raises(AuthenticationError):
        decode_access_token(token)

def test_decode_rejects_tampered_signature() -> None:
    token = create_access_token(user_id="user-123", role=Role.VIEWER)
    header, payload, signature = token.split(".")
    replacement = ("A" if signature[0] != "A" else "B")
    tampered = ".".join((header, payload, replacement + signature[1:]))
    with pytest.raises(AuthenticationError):
        decode_access_token(tampered)

def test_decode_rejects_wrong_issuer() -> None:
    now = datetime.now(UTC)
    token = jwt.encode({"sub":"user-123", "role":"viewer", "token_use":"access", "iss":"other", "aud":"zyron-client", "iat":now, "nbf":now, "exp":now + timedelta(minutes=5), "jti":"test"}, "unit-test-signing-secret-at-least-32-bytes-long", algorithm="HS256")
    with pytest.raises(AuthenticationError):
        decode_access_token(token)

def test_decode_rejects_wrong_audience() -> None:
    now = datetime.now(UTC)
    token = jwt.encode({"sub":"user-123", "role":"viewer", "token_use":"access", "iss":"zyron-api", "aud":"other-client", "iat":now, "nbf":now, "exp":now + timedelta(minutes=5), "jti":"test"}, "unit-test-signing-secret-at-least-32-bytes-long", algorithm="HS256")
    with pytest.raises(AuthenticationError):
        decode_access_token(token)

def test_decode_rejects_non_access_token_purpose() -> None:
    now = datetime.now(UTC)
    token = jwt.encode({"sub":"user-123", "role":"viewer", "token_use":"refresh", "iss":"zyron-api", "aud":"zyron-client", "iat":now, "nbf":now, "exp":now + timedelta(minutes=5), "jti":"test"}, "unit-test-signing-secret-at-least-32-bytes-long", algorithm="HS256")
    with pytest.raises(AuthenticationError, match="purpose"):
        decode_access_token(token)

def test_decode_rejects_unknown_role_claim() -> None:
    now = datetime.now(UTC)
    token = jwt.encode({"sub":"user-123", "role":"superuser", "token_use":"access", "iss":"zyron-api", "aud":"zyron-client", "iat":now, "nbf":now, "exp":now + timedelta(minutes=5), "jti":"test"}, "unit-test-signing-secret-at-least-32-bytes-long", algorithm="HS256")
    with pytest.raises(AuthenticationError, match="role"):
        decode_access_token(token)
