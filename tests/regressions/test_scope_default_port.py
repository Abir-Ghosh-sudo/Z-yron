# Regression test added in PR #28.
from zyron_api.policy.scope import AuthorizedTarget


def test_explicit_default_https_port_is_removed() -> None:
    target = AuthorizedTarget(origin="https://example.test:443")

    assert target.origin == "https://example.test"
