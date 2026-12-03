"""API tests for /health, /stats, error handling and request-size limits."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings, get_settings
from app.main import app
from tests.conftest import FakeAbuseIPDBClient
from tests.test_api_ips import assert_error


def test_health_demo_mode(client: TestClient) -> None:
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["mode"] == "demo"


def test_health_live_mode(client: TestClient, settings: Settings) -> None:
    live = settings.model_copy(update={"abuseipdb_api_key": SecretStr("a-key")})
    app.dependency_overrides[get_settings] = lambda: live
    body = client.get("/health").json()
    assert body["mode"] == "live"
    assert "a-key" not in str(body)


def test_stats_empty(client: TestClient) -> None:
    body = client.get("/stats").json()
    assert body["total_entries"] == 0
    assert body["by_tier"] == {"Low": 0, "Medium": 0, "High": 0, "Critical": 0, "Unscored": 0}
    assert body["by_status"] == {"new": 0, "investigating": 0, "blocked": 0, "cleared": 0}
    assert body["average_risk_score"] is None
    assert body["top_riskiest"] == []


def test_stats_counts_and_top(client: TestClient, add_ip: Any) -> None:
    for ip in ["8.8.8.8", "45.33.32.156", "45.155.205.233", "193.32.162.157", "185.220.101.1"]:
        add_ip(ip)
    client.patch("/ips/1", json={"status": "cleared"})
    body = client.get("/stats?top=3").json()
    assert body["total_entries"] == 5
    assert body["by_tier"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 2, "Unscored": 0}
    assert body["by_status"]["cleared"] == 1 and body["by_status"]["new"] == 4
    assert body["by_source"] == {"manual": 5, "log_import": 0}
    top = body["top_riskiest"]
    assert [t["ip_address"] for t in top] == ["185.220.101.1", "193.32.162.157", "45.155.205.233"]
    assert body["average_risk_score"] > 0


def test_stats_top_param_validated(client: TestClient) -> None:
    assert_error(client.get("/stats?top=0"), 422, "validation_error")


def test_unknown_route_and_method(client: TestClient) -> None:
    assert_error(client.get("/nope"), 404, "not_found")
    assert_error(client.delete("/ips"), 405, "method_not_allowed")


def test_malformed_json(client: TestClient) -> None:
    response = client.post("/ips", content=b"{not json", headers={"content-type": "application/json"})
    assert_error(response, 422, "validation_error")


def test_unexpected_error_hides_internals(client: TestClient, fake_client: FakeAbuseIPDBClient) -> None:
    fake_client.error = RuntimeError("database password is hunter2 at /srv/app/secret.py line 42")
    response = client.post("/ips", json={"ip_address": "8.8.8.8"})
    error = assert_error(response, 500, "internal_error")
    assert error["message"] == "An unexpected error occurred."
    assert "hunter2" not in response.text and "Traceback" not in response.text


def test_oversized_request_body_rejected(client: TestClient) -> None:
    huge = b'{"ips": ["' + b"1" * 2_000_000 + b'"]}'
    response = client.post("/ips/bulk", content=huge, headers={"content-type": "application/json"})
    assert_error(response, 413, "payload_too_large")


def test_openapi_docs_available(client: TestClient) -> None:
    assert client.get("/docs").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    for path in ["/ips", "/ips/{entry_id}", "/ips/{entry_id}/refresh", "/ips/bulk", "/import/log", "/stats", "/health"]:
        assert path in paths
