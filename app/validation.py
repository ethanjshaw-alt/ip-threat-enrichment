"""IP address validation.

Only *public, globally routable* addresses are accepted. Looking up private or
special-purpose addresses in a threat-intel service is meaningless (and on a
shared service, can leak information about your internal network), so they
are rejected with a clear message explaining why.
"""

from __future__ import annotations

import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Documentation / example ranges (RFC 5737, RFC 3849). Python groups these under
# "private", so they are listed explicitly to give a clearer error message.
_DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]

# Longest valid textual IPv6 address is 45 chars; anything much longer is junk.
_MAX_INPUT_LENGTH = 64


class InvalidIPError(ValueError):
    """Raised when an input is not a public IP address. The message is safe to show users."""


def _classify_non_public(ip: IPAddress) -> str | None:
    """Return a human-readable reason if ``ip`` is not a public address, else None.

    Order matters: the most specific / most useful explanation is checked first.
    """
    if ip.is_unspecified:
        return "is the unspecified address"
    if ip.is_loopback:
        return "is a loopback address"
    if ip.is_multicast:
        return "is a multicast address"
    if ip.is_link_local:
        return "is a link-local address"
    if ip.is_reserved:
        return "is in a reserved range"
    if any(ip.version == net.version and ip in net for net in _DOCUMENTATION_NETWORKS):
        return "is in a documentation/example range"
    if ip.is_private:
        return "is a private (internal network) address"
    if not ip.is_global:
        # e.g. 100.64.0.0/10 carrier-grade NAT, or other special-purpose blocks
        return "is not a globally routable address"
    return None


def parse_public_ip(raw: str) -> str:
    """Validate ``raw`` and return the IP in canonical (compressed) form.

    Raises:
        InvalidIPError: if the value is malformed or not a public address.

    Examples:
        >>> parse_public_ip(" 8.8.8.8 ")
        '8.8.8.8'
        >>> parse_public_ip("2001:4860:4860:0:0:0:0:8888")
        '2001:4860:4860::8888'
    """
    if not isinstance(raw, str):
        raise InvalidIPError("IP address must be a string.")
    value = raw.strip()
    if not value:
        raise InvalidIPError("IP address must not be empty.")
    if len(value) > _MAX_INPUT_LENGTH:
        raise InvalidIPError("IP address is too long.")
    if "%" in value:
        raise InvalidIPError(f"'{value}' contains an IPv6 zone ID, which is not allowed.")
    if "/" in value:
        raise InvalidIPError(f"'{value}' looks like a network range; submit a single IP address.")

    try:
        ip: IPAddress = ipaddress.ip_address(value)
    except ValueError:
        raise InvalidIPError(f"'{value}' is not a valid IPv4 or IPv6 address.") from None

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1) so it can't bypass the private-range check.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    reason = _classify_non_public(ip)
    if reason:
        raise InvalidIPError(f"{ip} {reason}; only public IP addresses can be enriched.")

    return ip.compressed


def is_public_ip(raw: str) -> bool:
    """Convenience boolean form of :func:`parse_public_ip`."""
    try:
        parse_public_ip(raw)
    except InvalidIPError:
        return False
    return True
