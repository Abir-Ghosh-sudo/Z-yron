import pytest

from zyron_api.persistence.users import normalize_email


def test_email_normalization_trims_and_casefolds() -> None:
    assert normalize_email("  AbIr@Example.TEST  ") == "abir@example.test"


def test_email_normalization_rejects_missing_at_sign() -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email("invalid-email.example")


def test_email_normalization_rejects_multiple_at_signs() -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email("first@@example.test")


def test_email_normalization_rejects_empty_local_part() -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email("@example.test")


def test_email_normalization_rejects_domain_without_dot() -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email("user@localhost")


def test_email_normalization_rejects_oversized_address() -> None:
    with pytest.raises(ValueError, match="valid email"):
        normalize_email("a" * 310 + "@example.test")

def test_email_normalization_preserves_plus_addressing() -> None:
    assert normalize_email("security+alerts@example.test") == "security+alerts@example.test"

def test_email_normalization_uses_unicode_casefold() -> None:
    assert normalize_email("Straße@example.test") == "strasse@example.test"

def test_email_normalization_accepts_320_character_address() -> None:
    address = "a" * 64 + "@" + "b" * 250 + ".test"
    assert len(address) == 320
    assert normalize_email(address) == address

def test_email_normalization_rejects_321_character_address() -> None:
    address = "a" * 65 + "@" + "b" * 250 + ".test"
    assert len(address) == 321
    with pytest.raises(ValueError, match="valid email"):
        normalize_email(address)

def test_email_normalization_casefolds_local_and_domain_parts() -> None:
    assert normalize_email("Admin+Zyron@Example.COM") == "admin+zyron@example.com"
