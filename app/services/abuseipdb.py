"""AbuseIPDB v2 client, with a live implementation and an offline demo implementation.

Both clients expose the same method::

    client.check(ip) -> dict   # the "data" object of an AbuseIPDB /check response

so the rest of the app doesn't care which mode is active.

API reference: https://docs.abuseipdb.com/#check-endpoint
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

import httpx

from app.config import Settings, get_settings
from app.errors import RateLimitedError, UpstreamError

logger = logging.getLogger(__name__)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


class AbuseIPDBClient(Protocol):
    mode: str

    def check(self, ip: str) -> dict[str, Any]:
        """Return the ``data`` object of an AbuseIPDB /check response for ``ip``."""
        ...


# ---------------------------------------------------------------------------
# Live client
# ---------------------------------------------------------------------------
def parse_retry_after(value: str | None, default: int) -> int:
    """Parse a Retry-After header (seconds, or an HTTP date) into whole seconds (>= 1)."""
    if not value:
        return default
    value = value.strip()
    if value.isdigit():
        return max(1, int(value))
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return default
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(1, int((when - datetime.now(timezone.utc)).total_seconds()))


class LiveAbuseIPDBClient:
    """Calls the real AbuseIPDB API.

    Rate limiting: when AbuseIPDB answers HTTP 429, the client remembers the
    ``Retry-After`` time and *refuses to call the API again until then*
    (raising :class:`RateLimitedError` immediately). This back-off stops the
    app from burning requests against a limit that has already been hit.
    Transient failures (network errors, HTTP 5xx) are retried a few times with
    exponential back-off.
    """

    mode = "live"

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.Client | None = None,
        max_attempts: int = 3,
        retry_base_delay: float = 0.5,
    ) -> None:
        if settings.abuseipdb_api_key is None:
            raise ValueError("LiveAbuseIPDBClient requires an API key")
        self._settings = settings
        self._http = http_client or httpx.Client(timeout=settings.abuseipdb_timeout_seconds)
        self._max_attempts = max_attempts
        self._retry_base_delay = retry_base_delay
        self._blocked_until: float = 0.0  # time.monotonic() value
        self._lock = threading.Lock()

    def _headers(self) -> dict[str, str]:
        # The key is only ever placed in this header - it is never logged or put in the URL.
        assert self._settings.abuseipdb_api_key is not None
        return {"Key": self._settings.abuseipdb_api_key.get_secret_value(), "Accept": "application/json"}

    def seconds_until_unblocked(self) -> int:
        return max(0, int(self._blocked_until - time.monotonic() + 0.999))

    def check(self, ip: str) -> dict[str, Any]:
        remaining = self.seconds_until_unblocked()
        if remaining > 0:
            logger.warning("AbuseIPDB lookup skipped for %s: backing off for %ss after HTTP 429", ip, remaining)
            raise RateLimitedError(remaining)

        url = f"{self._settings.abuseipdb_base_url}/check"
        params = {"ipAddress": ip, "maxAgeInDays": self._settings.max_age_in_days, "verbose": ""}

        for attempt in range(1, self._max_attempts + 1):
            started = time.perf_counter()
            try:
                response = self._http.get(url, params=params, headers=self._headers())
            except httpx.HTTPError as exc:
                logger.warning("AbuseIPDB lookup %s failed (attempt %d): %s", ip, attempt, type(exc).__name__)
                if attempt < self._max_attempts:
                    time.sleep(self._retry_base_delay * 2 ** (attempt - 1))
                    continue
                raise UpstreamError("Could not reach AbuseIPDB.") from None

            elapsed_ms = (time.perf_counter() - started) * 1000
            logger.info("AbuseIPDB lookup ip=%s status=%d time=%.0fms", ip, response.status_code, elapsed_ms)

            if response.status_code == 429:
                retry_after = parse_retry_after(
                    response.headers.get("Retry-After"), self._settings.rate_limit_default_backoff_seconds
                )
                with self._lock:
                    self._blocked_until = time.monotonic() + retry_after
                logger.error(
                    "AbuseIPDB rate limit hit (remaining=%s, reset=%s); backing off %ss",
                    response.headers.get("X-RateLimit-Remaining"),
                    response.headers.get("X-RateLimit-Reset"),
                    retry_after,
                )
                raise RateLimitedError(retry_after)

            if response.status_code in (401, 403):
                logger.error("AbuseIPDB rejected the API key (HTTP %d). Check ABUSEIPDB_API_KEY.", response.status_code)
                raise UpstreamError("AbuseIPDB rejected the configured API key.")

            if response.status_code >= 500:
                if attempt < self._max_attempts:
                    time.sleep(self._retry_base_delay * 2 ** (attempt - 1))
                    continue
                raise UpstreamError(f"AbuseIPDB returned HTTP {response.status_code}.")

            if response.status_code != 200:
                logger.error("AbuseIPDB returned HTTP %d for %s", response.status_code, ip)
                raise UpstreamError(f"AbuseIPDB returned HTTP {response.status_code}.")

            try:
                data = response.json()["data"]
            except (ValueError, KeyError, TypeError):
                logger.error("AbuseIPDB returned an unexpected body for %s", ip)
                raise UpstreamError("AbuseIPDB returned an unexpected response.") from None
            if not isinstance(data, dict):
                raise UpstreamError("AbuseIPDB returned an unexpected response.")
            return data

        raise UpstreamError()  # pragma: no cover - loop always returns or raises


# ---------------------------------------------------------------------------
# Demo client
# ---------------------------------------------------------------------------
# Specific demo IPs -> fixture files (see app/fixtures/README.md).
DEMO_IPS: dict[str, str] = {
    "8.8.8.8": "low.json",
    "45.33.32.156": "medium.json",
    "45.155.205.233": "high.json",
    "193.32.162.157": "critical.json",
    "185.220.101.1": "tor.json",
}


class DemoAbuseIPDBClient:
    """Offline stand-in for AbuseIPDB, used when no API key is configured.

    Known demo IPs return the matching fixture. Any other public IP gets a
    deterministic synthetic response derived from a SHA-256 hash of the IP, so
    the same IP always gets the same result.
    """

    mode = "demo"

    def __init__(self, fixtures_dir: Path = FIXTURES_DIR) -> None:
        self._fixtures_dir = fixtures_dir

    @staticmethod
    def _iso(days_ago: float | None, now: datetime) -> str | None:
        if days_ago is None:
            return None
        return (now - timedelta(days=days_ago)).replace(microsecond=0).isoformat()

    def _from_fixture(self, ip: str, filename: str, now: datetime) -> dict[str, Any]:
        raw = json.loads((self._fixtures_dir / filename).read_text(encoding="utf-8"))
        data: dict[str, Any] = raw["data"]
        days_ago = raw.get("_demo", {}).get("last_reported_days_ago")
        data["lastReportedAt"] = self._iso(days_ago, now)
        data["ipAddress"] = ip
        return data

    def _synthetic(self, ip: str, now: datetime) -> dict[str, Any]:
        digest = hashlib.sha256(ip.encode()).digest()
        bucket = digest[0] % 100  # decides the overall profile
        n1, n2, n3 = digest[1], digest[2], digest[3]  # 0-255, used to vary numbers

        if bucket < 40:  # clean
            score, reports, users, days = 0, 0, 0, None
        elif bucket < 65:  # light, old activity
            score, reports, users, days = 5 + n1 % 25, 1 + n2 % 8, 1 + n3 % 4, 30 + n1 % 60
        elif bucket < 85:  # moderately reported
            score, reports, users, days = 30 + n1 % 40, 10 + n2 % 50, 5 + n3 % 20, 3 + n1 % 20
        elif bucket < 97:  # heavily reported
            score, reports, users, days = 75 + n1 % 26, 80 + n2 * 4, 30 + n3, n1 % 3
        else:  # Tor exit
            score, reports, users, days = 90 + n1 % 11, 200 + n2 * 5, 60 + n3, n1 % 2
        users = min(users, reports)
        countries = ["US", "CN", "RU", "DE", "NL", "BR", "IN", "VN", "FR", "GB"]
        return {
            "ipAddress": ip,
            "isPublic": True,
            "ipVersion": 6 if ":" in ip else 4,
            "isWhitelisted": False,
            "abuseConfidenceScore": score,
            "countryCode": countries[n2 % len(countries)],
            "usageType": "Data Center/Web Hosting/Transit" if score else "Fixed Line ISP",
            "isp": "Demo Synthetic Network",
            "domain": "demo.invalid",
            "hostnames": [],
            "isTor": bucket >= 97,
            "totalReports": reports,
            "numDistinctUsers": users,
            "lastReportedAt": self._iso(days, now),
            "reports": [],
        }

    def check(self, ip: str) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        filename = DEMO_IPS.get(ip)
        data = self._from_fixture(ip, filename, now) if filename else self._synthetic(ip, now)
        logger.info(
            "AbuseIPDB lookup ip=%s mode=demo source=%s", ip, filename or "synthetic"
        )
        return data


# ---------------------------------------------------------------------------
# Factory / FastAPI dependency
# ---------------------------------------------------------------------------
@lru_cache
def _build_client(demo: bool) -> AbuseIPDBClient:
    settings = get_settings()
    return DemoAbuseIPDBClient() if demo else LiveAbuseIPDBClient(settings)


def get_abuseipdb_client() -> AbuseIPDBClient:
    """FastAPI dependency returning a shared client (so 429 back-off state is shared too)."""
    return _build_client(get_settings().demo_mode)
