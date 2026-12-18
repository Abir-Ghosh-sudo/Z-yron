# Regression test added in PR #27.
from zyron_api.policy.scope import AuthorizedTarget


def test_unicode_hostname_is_normalized_to_idna_ascii() -> None:
    target = AuthorizedTarget(origin="https://bücher.example")

    assert target.origin == "https://xn--bcher-kva.example"
