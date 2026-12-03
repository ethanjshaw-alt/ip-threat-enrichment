"""Extract IP addresses from log files (auth.log, web access logs, firewall logs, ...).

The approach is deliberately simple and format-agnostic:

1. A regex finds *candidate* IPv4 and IPv6 strings anywhere in each line.
2. Every candidate is confirmed with Python's ``ipaddress`` module, so things
   that merely look similar (timestamps like ``10:22:33``, version numbers
   like ``1.2.3.4.5``) are discarded.
3. Results are de-duplicated, keeping the order of first appearance, with a
   count of how many times each IP was seen.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# Not preceded by a digit/dot, and not followed by a digit or ".digit" (so 1.2.3.4.5 is skipped).
IPV4_RE = re.compile(rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\d|\.\d)")
# Hex groups and colons (optionally ending in an embedded IPv4), at least two colons.
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![0-9A-Fa-f:.])"
)


@dataclass
class ExtractionResult:
    ips: list[str] = field(default_factory=list)  # unique, canonical, in order of first appearance
    counts: Counter[str] = field(default_factory=Counter)  # occurrences per IP
    lines_scanned: int = 0


def _canonical(candidate: str) -> str | None:
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.compressed


def extract_ips(text: str) -> ExtractionResult:
    """Return every distinct, syntactically valid IP address found in ``text``.

    Public/private filtering is *not* done here; that is the job of
    ``app.validation`` so the import can report why each IP was skipped.
    """
    result = ExtractionResult()
    for line in text.splitlines():
        result.lines_scanned += 1
        candidates = IPV4_RE.findall(line)
        if ":" in line:
            # IPv6 candidates with an embedded IPv4 part (e.g. ::ffff:1.2.3.4) are skipped:
            # the IPv4 regex above already caught that address, and counting it twice is wrong.
            candidates += [
                m for m in IPV6_CANDIDATE_RE.findall(line) if m.count(":") >= 2 and "." not in m
            ]
        for candidate in candidates:
            ip = _canonical(candidate)
            if ip is None:
                continue
            if ip not in result.counts:
                result.ips.append(ip)
            result.counts[ip] += 1
    return result
