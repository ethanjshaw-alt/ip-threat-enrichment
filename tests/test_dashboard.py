"""Tests for the dashboard page and its static assets."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_root_redirects_to_dashboard(client: TestClient) -> None:
    response = client.get("/", follow_redirects=False)
    assert response.status_code in (302, 307)
    assert response.headers["location"] == "/dashboard"


def test_dashboard_renders_with_mode_and_security_headers(client: TestClient) -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "IP Threat Watchlist" in response.text
    assert "Demo mode" in response.text
    csp = response.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "<script>" not in response.text  # no inline scripts (CSP would block them anyway)


def test_static_assets_served(client: TestClient) -> None:
    js = client.get("/static/dashboard.js")
    assert js.status_code == 200 and "innerHTML" not in js.text.replace("never innerHTML", "")
    assert client.get("/static/dashboard.css").status_code == 200


def test_dashboard_not_in_api_schema(client: TestClient) -> None:
    assert "/dashboard" not in client.get("/openapi.json").json()["paths"]
