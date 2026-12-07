import pytest

from zyron_api.persistence.users import normalize_email


def test_normalize_email_trims_and_casefolds() -> None:
    assert normalize_email("  Alice.Example@Example.COM ") == "alice.example@example.com"


@pytest.mark.parametrize("value", ["", "missing-at.example.com", "@example.com", "user@", "a@b"])
def test_normalize_email_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_email(value)
