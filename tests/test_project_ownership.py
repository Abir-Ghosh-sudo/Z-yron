from __future__ import annotations

import pytest

from zyron_api.projects.ownership import (
    OwnershipVerificationError,
    generate_challenge_token,
    normalize_domain,
    parse_github_repository,
    token_digest,
)


def test_generated_challenge_is_high_entropy_and_dns_safe() -> None:
    token = generate_challenge_token()
    assert len(token) >= 32
    assert token.isascii()
    assert token_digest(token) != token


def test_challenge_tokens_are_not_accepted_with_arbitrary_text() -> None:
    with pytest.raises(OwnershipVerificationError):
        token_digest("short")


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/acme/api", ("acme", "api")),
        ("https://github.com/acme/api.git", ("acme", "api")),
        ("https://github.com/Org-1/project_2/", ("Org-1", "project_2")),
    ],
)
def test_github_repository_url_is_parsed(url: str, expected: tuple[str, str]) -> None:
    assert parse_github_repository(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/api",
        "https://github.com.evil.test/acme/api",
        "https://user@github.com/acme/api",
        "https://github.com/acme/api/tree/main",
        "https://github.com/acme",
        "https://github.com/acme/api?redirect=evil",
        "https://github.com:444/acme/api",
    ],
)
def test_github_repository_parser_rejects_untrusted_urls(url: str) -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository(url)


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("Example.COM", "example.com"),
        ("api.example.com.", "api.example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_domain_normalization(domain: str, expected: str) -> None:
    assert normalize_domain(domain) == expected


@pytest.mark.parametrize(
    "domain", ["127.0.0.1", "localhost", "bad/path", "-bad.example", "a..example"]
)
def test_invalid_domains_are_rejected(domain: str) -> None:
    with pytest.raises(OwnershipVerificationError):
        normalize_domain(domain)


def test_generated_challenge_tokens_are_unique() -> None:
    assert generate_challenge_token() != generate_challenge_token()


def test_challenge_digest_is_deterministic() -> None:
    token = generate_challenge_token()
    assert token_digest(token) == token_digest(token)


def test_challenge_digest_changes_when_token_changes() -> None:
    first = generate_challenge_token()
    second = generate_challenge_token()
    assert token_digest(first) != token_digest(second)


def test_github_host_and_scheme_are_case_insensitive() -> None:
    assert parse_github_repository("HTTPS://GITHUB.COM/Acme/Api") == ("Acme", "Api")


def test_github_default_https_port_is_accepted() -> None:
    assert parse_github_repository("https://github.com:443/acme/api") == ("acme", "api")


def test_github_repository_query_string_is_rejected() -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository("https://github.com/acme/api?ref=main")


def test_github_repository_fragment_is_rejected() -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository("https://github.com/acme/api#readme")


def test_github_encoded_path_separator_is_rejected() -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository("https://github.com/acme%2Fother/api")


def test_github_owner_whitespace_is_rejected() -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository("https://github.com/ac me/api")


def test_github_repository_name_whitespace_is_rejected() -> None:
    with pytest.raises(OwnershipVerificationError):
        parse_github_repository("https://github.com/acme/my api")
