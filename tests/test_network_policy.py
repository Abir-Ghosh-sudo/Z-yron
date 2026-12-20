import pytest

from zyron_api.policy.network import UnsafeDestination, validate_resolved_addresses


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.10.20",
        "0.0.0.0",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "192.0.2.10",
        "2001:db8::1",
    ],
)
def test_rejects_non_global_destinations(address: str) -> None:
    with pytest.raises(UnsafeDestination):
        validate_resolved_addresses([address])


def test_accepts_public_ipv4_and_ipv6() -> None:
    result = validate_resolved_addresses(["1.1.1.1", "2606:4700:4700::1111"])
    assert tuple(map(str, result)) == ("1.1.1.1", "2606:4700:4700::1111")


def test_rejects_mixed_public_and_private_dns_answers() -> None:
    with pytest.raises(UnsafeDestination):
        validate_resolved_addresses(["1.1.1.1", "127.0.0.1"])


@pytest.mark.parametrize("answers", [[], ["not-an-ip"], ["fe80::1%eth0"]])
def test_rejects_empty_malformed_or_scoped_answers(answers: list[str]) -> None:
    with pytest.raises(UnsafeDestination):
        validate_resolved_addresses(answers)


def test_deduplicates_equivalent_answers() -> None:
    result = validate_resolved_addresses(["1.1.1.1", "1.1.1.1"])
    assert tuple(map(str, result)) == ("1.1.1.1",)
