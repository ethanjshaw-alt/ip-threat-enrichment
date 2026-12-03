"""Tests for the AbuseIPDB clients. The live client talks to an httpx MockTransport - no network."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from typing import Any, Callable

import httpx
import pytest

from app.config import Settings
from app.errors import RateLimitedError, UpstreamError
from app.services.abuseipdb import DEMO_IPS, DemoAbuseIPDBClient, LiveAbuseIPDBClient, parse_retry_after

API_KEY = "test-secret-key-123"
SAMPLE: dict[str, Any] = {
    "data": {
        "ipAddress": "45.155.205.233",
        "abuseConfidenceScore": 78,
        "totalReports": 64,
        "numDistinctUsers": 27,
        "lastReportedAt": "2026-12-01T03:22:47+00:00",
        "isTor": False,
        "isWhitelisted": False,
    }
}


def make_live(handler: Callable[[httpx.Request], httpx.Response], **settings: Any) -> LiveAbuseIPDBClient:
    cfg = Settings(_env_file=None, abuseipdb_api_key=API_KEY, **settings)  # type: ignore[call-arg]
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return LiveAbuseIPDBClient(cfg, http_client=http, retry_base_delay=0)


def test_live_request_shape() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=SAMPLE)

    data = make_live(handler).check("45.155.205.233")
    assert data["abuseConfidenceScore"] == 78
    request = seen[0]
    assert request.url.path == "/api/v2/check"
    assert request.url.params["ipAddress"] == "45.155.205.233"
    assert request.url.params["maxAgeInDays"] == "90"
    assert "verbose" in request.url.params
    assert request.headers["Key"] == API_KEY
    assert request.headers["Accept"] == "application/json"
    assert API_KEY not in str(request.url)  # key only in the header, never in the URL


def test_429_raises_and_backs_off_without_calling_again() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            429,
            headers={"Retry-After": "120", "X-RateLimit-Remaining": "0"},
            json={"errors": [{"detail": "Daily rate limit of 1000 requests exceeded", "status": 429}]},
        )

    client = make_live(handler)
    with pytest.raises(RateLimitedError) as first:
        client.check("1.2.3.4")
    assert first.value.details == {"retry_after_seconds": 120}
    assert first.value.headers == {"Retry-After": "120"}

    # Second call during the back-off window must not hit the API at all.
    with pytest.raises(RateLimitedError):
        client.check("5.6.7.8")
    assert calls == 1
    assert 0 < client.seconds_until_unblocked() <= 120


def test_429_without_retry_after_uses_default_backoff() -> None:
    client = make_live(lambda r: httpx.Response(429), rate_limit_default_backoff_seconds=45)
    with pytest.raises(RateLimitedError) as exc:
        client.check("1.2.3.4")
    assert exc.value.details == {"retry_after_seconds": 45}


def test_parse_retry_after_formats() -> None:
    assert parse_retry_after("30", 60) == 30
    assert parse_retry_after(None, 60) == 60
    assert parse_retry_after("garbage", 60) == 60
    future = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=300), usegmt=True)
    assert 290 <= parse_retry_after(future, 60) <= 300


@pytest.mark.parametrize("status", [401, 403])
def test_bad_api_key_is_upstream_error(status: int) -> None:
    with pytest.raises(UpstreamError, match="rejected the configured API key"):
        make_live(lambda r: httpx.Response(status, json={"errors": []})).check("1.2.3.4")


def test_server_errors_are_retried() -> None:
    responses = iter([httpx.Response(503), httpx.Response(200, json=SAMPLE)])
    assert make_live(lambda r: next(responses)).check("1.2.3.4")["totalReports"] == 64


def test_persistent_server_error_gives_upstream_error() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    with pytest.raises(UpstreamError):
        make_live(handler).check("1.2.3.4")
    assert calls == 3


def test_network_error_gives_upstream_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    with pytest.raises(UpstreamError, match="Could not reach"):
        make_live(handler).check("1.2.3.4")


def test_unexpected_body_gives_upstream_error() -> None:
    with pytest.raises(UpstreamError, match="unexpected"):
        make_live(lambda r: httpx.Response(200, text="<html>oops</html>")).check("1.2.3.4")


def test_api_key_never_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    make_live(lambda r: httpx.Response(200, json=SAMPLE)).check("1.2.3.4")
    with pytest.raises(RateLimitedError):
        make_live(lambda r: httpx.Response(429)).check("1.2.3.4")
    with pytest.raises(UpstreamError):
        make_live(lambda r: httpx.Response(401)).check("1.2.3.4")
    assert caplog.records  # something was logged...
    assert API_KEY not in caplog.text  # ...but never the key


def test_settings_mask_api_key() -> None:
    cfg = Settings(_env_file=None, abuseipdb_api_key=API_KEY)  # type: ignore[call-arg]
    assert API_KEY not in repr(cfg) and API_KEY not in str(cfg.model_dump())
    assert not cfg.demo_mode


def test_blank_api_key_means_demo_mode() -> None:
    assert Settings(_env_file=None, abuseipdb_api_key="   ").demo_mode  # type: ignore[call-arg]
    assert Settings(_env_file=None).demo_mode  # type: ignore[call-arg]


# --- Demo client -------------------------------------------------------------
@pytest.mark.parametrize("ip", list(DEMO_IPS))
def test_demo_fixtures_have_abuseipdb_shape(ip: str) -> None:
    data = DemoAbuseIPDBClient().check(ip)
    for key in (
        "abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt", "countryCode",
        "isp", "domain", "usageType", "isTor", "isWhitelisted",
    ):
        assert key in data
    assert data["ipAddress"] == ip
    assert "_demo" not in data


def test_demo_tor_fixture_is_tor() -> None:
    assert DemoAbuseIPDBClient().check("185.220.101.1")["isTor"] is True


def test_demo_last_reported_is_relative_to_now() -> None:
    data = DemoAbuseIPDBClient().check("45.155.205.233")  # fixture says 2 days ago
    reported = datetime.fromisoformat(data["lastReportedAt"])
    age = datetime.now(timezone.utc) - reported
    assert timedelta(days=1.9) < age < timedelta(days=2.1)


def test_demo_synthetic_is_deterministic() -> None:
    client = DemoAbuseIPDBClient()
    first = client.check("91.240.118.172")
    second = client.check("91.240.118.172")
    first.pop("lastReportedAt"), second.pop("lastReportedAt")
    assert first == second
    assert first["isp"] == "Demo Synthetic Network"
    assert first["domain"] == "demo.invalid"
