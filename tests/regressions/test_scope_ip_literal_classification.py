# Regression test added in PR #33.
from zyron_api.policy.scope import is_public_ip_literal


def test_public_ip_literal_is_classified_as_global() -> None:
    assert is_public_ip_literal("8.8.8.8")


def test_private_ip_literal_is_not_classified_as_global() -> None:
    assert not is_public_ip_literal("192.168.1.10")
