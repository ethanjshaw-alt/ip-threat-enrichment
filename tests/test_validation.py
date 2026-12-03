"""Unit tests for IP validation (app/validation.py) and tag validation (app/schemas.py)."""

from __future__ import annotations

import pytest

from app.schemas import validate_tags
from app.validation import InvalidIPError, is_public_ip, parse_public_ip


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.8.8.8", "8.8.8.8"),
        ("  1.1.1.1\n", "1.1.1.1"),  # whitespace trimmed
        ("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"),  # IPv6 compressed
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
        ("::ffff:8.8.4.4", "8.8.4.4"),  # IPv4-mapped IPv6 unwrapped
    ],
)
def test_valid_public_ips_are_normalised(raw: str, expected: str) -> None:
    assert parse_public_ip(raw) == expected
    assert is_public_ip(raw)


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("", "must not be empty"),
        ("not-an-ip", "not a valid IPv4 or IPv6 address"),
        ("999.1.1.1", "not a valid"),
        ("1.2.3", "not a valid"),
        ("01.2.3.4", "not a valid"),  # leading zeros are ambiguous (octal) and rejected
        ("1.2.3.4.5", "not a valid"),
        ("1.2.3.0/24", "network range"),
        ("fe80::1%eth0", "zone ID"),
        ("1" * 80, "too long"),
    ],
)
def test_malformed_ips_rejected(raw: str, fragment: str) -> None:
    with pytest.raises(InvalidIPError, match=fragment):
        parse_public_ip(raw)


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ("10.0.0.1", "private"),
        ("172.16.5.4", "private"),
        ("192.168.1.1", "private"),
        ("fc00::1", "private"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("224.0.0.1", "multicast"),
        ("ff02::1", "multicast"),
        ("240.0.0.1", "reserved"),
        ("255.255.255.255", "reserved"),
        ("169.254.10.10", "link-local"),
        ("fe80::1", "link-local"),
        ("0.0.0.0", "unspecified"),
        ("198.51.100.7", "documentation"),
        ("2001:db8::1", "documentation"),
        ("100.64.0.1", "not a globally routable"),  # carrier-grade NAT
        ("::ffff:10.0.0.1", "private"),  # mapped address can't sneak past the check
    ],
)
def test_non_public_ranges_rejected_with_reason(raw: str, fragment: str) -> None:
    with pytest.raises(InvalidIPError, match=fragment):
        parse_public_ip(raw)
    assert not is_public_ip(raw)


def test_tags_are_normalised_and_deduplicated() -> None:
    assert validate_tags(["SSH", " ssh ", "Brute-Force", "cve:2024-1234"]) == [
        "ssh",
        "brute-force",
        "cve:2024-1234",
    ]


@pytest.mark.parametrize("bad", ["", "has space", "<script>", "x" * 33, "-leading-dash"])
def test_invalid_tags_rejected(bad: str) -> None:
    with pytest.raises(ValueError, match="Invalid tag"):
        validate_tags([bad])


def test_too_many_tags_rejected() -> None:
    with pytest.raises(ValueError, match="Too many tags"):
        validate_tags([f"t{i}" for i in range(21)])
