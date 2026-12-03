"""API tests for the /ips endpoints."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.errors import RateLimitedError, UpstreamError
from tests.conftest import FakeAbuseIPDBClient


def assert_error(response: Any, status: int, code: str) -> dict[str, Any]:
    """Every error uses the same JSON shape: {"error": {"code", "message", "details"}}."""
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == code
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    return body["error"]


# --- POST /ips ---------------------------------------------------------------
def test_create_enriches_and_scores(client: TestClient) -> None:
    response = client.post(
        "/ips", json={"ip_address": " 45.155.205.233 ", "notes": "ssh brute force", "tags": ["SSH", "prod"]}
    )
    assert response.status_code == 201
    body = response.json()
    assert body["ip_address"] == "45.155.205.233"
    assert body["status"] == "new"
    assert body["source"] == "manual"
    assert body["tags"] == ["ssh", "prod"]
    assert body["abuse_confidence_score"] == 78
    assert body["total_reports"] == 64
    assert body["num_distinct_users"] == 27
    assert body["country_code"] == "RU"
    assert body["is_tor"] is False
    assert body["risk_tier"] == "High"
    assert 50 <= body["risk_score"] < 75
    assert any("27 distinct users" in r for r in body["risk_reasons"])
    assert body["last_checked_at"] is not None


def test_create_tor_node_is_critical(add_ip: Any) -> None:
    body = add_ip("185.220.101.1")
    assert body["is_tor"] is True
    assert body["risk_tier"] == "Critical"
    assert any(r.startswith("Tor exit node") for r in body["risk_reasons"])


def test_create_duplicate_conflict(client: TestClient, add_ip: Any) -> None:
    first = add_ip("8.8.8.8")
    error = assert_error(client.post("/ips", json={"ip_address": "8.8.8.8"}), 409, "conflict")
    assert error["details"] == {"id": first["id"]}


@pytest.mark.parametrize(
    ("ip", "fragment"),
    [
        ("not-an-ip", "not a valid"),
        ("10.0.0.1", "private"),
        ("127.0.0.1", "loopback"),
        ("224.0.0.5", "multicast"),
        ("240.1.2.3", "reserved"),
    ],
)
def test_create_rejects_bad_ips_with_422(client: TestClient, ip: str, fragment: str) -> None:
    error = assert_error(client.post("/ips", json={"ip_address": ip}), 422, "validation_error")
    assert fragment in error["message"]
    assert error["details"][0]["field"] == "ip_address"


def test_create_rejects_unknown_fields(client: TestClient) -> None:
    error = assert_error(client.post("/ips", json={"ip_address": "8.8.8.8", "risk_score": 0}), 422, "validation_error")
    assert error["details"][0]["field"] == "risk_score"


def test_create_rejects_bad_status_and_long_notes(client: TestClient) -> None:
    assert_error(client.post("/ips", json={"ip_address": "8.8.8.8", "status": "pwned"}), 422, "validation_error")
    assert_error(client.post("/ips", json={"ip_address": "8.8.8.8", "notes": "x" * 2001}), 422, "validation_error")


def test_create_rate_limited_returns_429_and_saves_nothing(client: TestClient, fake_client: FakeAbuseIPDBClient) -> None:
    fake_client.error = RateLimitedError(90)
    response = client.post("/ips", json={"ip_address": "8.8.8.8"})
    error = assert_error(response, 429, "rate_limited")
    assert error["details"] == {"retry_after_seconds": 90}
    assert response.headers["Retry-After"] == "90"
    assert client.get("/ips").json()["total"] == 0


def test_create_upstream_failure_returns_502(client: TestClient, fake_client: FakeAbuseIPDBClient) -> None:
    fake_client.error = UpstreamError()
    assert_error(client.post("/ips", json={"ip_address": "8.8.8.8"}), 502, "upstream_error")


def test_cache_reused_after_delete_and_readd(client: TestClient, add_ip: Any, fake_client: FakeAbuseIPDBClient) -> None:
    entry = add_ip("45.33.32.156")
    assert client.delete(f"/ips/{entry['id']}").status_code == 204
    add_ip("45.33.32.156")
    assert fake_client.calls == ["45.33.32.156"]  # second add served from cache


# --- GET /ips ----------------------------------------------------------------
@pytest.fixture
def populated(add_ip: Any, client: TestClient) -> dict[str, dict[str, Any]]:
    entries = {
        "low": add_ip("8.8.8.8", tags=["dns"]),
        "medium": add_ip("45.33.32.156", tags=["scanner"]),
        "high": add_ip("45.155.205.233", tags=["ssh", "brute_force"]),
        "critical": add_ip("193.32.162.157", tags=["web"]),
        "tor": add_ip("185.220.101.1", tags=["tor"]),
    }
    client.patch(f"/ips/{entries['high']['id']}", json={"status": "blocked"})
    return entries


def ips_of(response: Any) -> list[str]:
    return [item["ip_address"] for item in response.json()["items"]]


def test_list_default_sorted_by_risk_desc(client: TestClient, populated: Any) -> None:
    response = client.get("/ips")
    assert response.status_code == 200
    scores = [i["risk_score"] for i in response.json()["items"]]
    assert scores == sorted(scores, reverse=True)
    assert response.json()["total"] == 5


def test_list_filter_by_tier(client: TestClient, populated: Any) -> None:
    assert sorted(ips_of(client.get("/ips?risk_tier=Critical"))) == ["185.220.101.1", "193.32.162.157"]


def test_list_filter_by_status(client: TestClient, populated: Any) -> None:
    assert ips_of(client.get("/ips?status=blocked")) == ["45.155.205.233"]


def test_list_filter_by_min_score(client: TestClient, populated: Any) -> None:
    items = client.get("/ips?min_score=50").json()["items"]
    assert len(items) == 3 and all(i["risk_score"] >= 50 for i in items)


def test_list_filter_by_tag_exact_match(client: TestClient, populated: Any) -> None:
    assert ips_of(client.get("/ips?tag=brute_force")) == ["45.155.205.233"]
    assert ips_of(client.get("/ips?tag=brute")) == []  # partial tag doesn't match
    assert ips_of(client.get("/ips?tag=brutexforce")) == []  # '_' is not a wildcard


def test_list_sort_and_paginate(client: TestClient, populated: Any) -> None:
    response = client.get("/ips?sort_by=ip_address&order=asc&limit=2&offset=1")
    body = response.json()
    assert body["total"] == 5 and body["limit"] == 2 and body["offset"] == 1
    assert ips_of(response) == ["193.32.162.157", "45.155.205.233"]


def test_list_combined_filters(client: TestClient, populated: Any) -> None:
    assert ips_of(client.get("/ips?status=new&min_score=75")) == ["185.220.101.1", "193.32.162.157"]


@pytest.mark.parametrize(
    "query", ["risk_tier=Extreme", "status=x", "min_score=101", "sort_by=password", "order=up", "limit=0", "limit=501", "tag=a%20b"]
)
def test_list_invalid_query_params(client: TestClient, query: str) -> None:
    assert_error(client.get(f"/ips?{query}"), 422, "validation_error")


# --- GET /ips/{id} -----------------------------------------------------------
def test_get_one(client: TestClient, add_ip: Any) -> None:
    created = add_ip("193.32.162.157")
    response = client.get(f"/ips/{created['id']}")
    assert response.status_code == 200
    assert response.json() == created


def test_get_missing_and_bad_id(client: TestClient) -> None:
    assert_error(client.get("/ips/999"), 404, "not_found")
    assert_error(client.get("/ips/abc"), 422, "validation_error")


# --- PATCH /ips/{id} ---------------------------------------------------------
def test_patch_updates_only_sent_fields(client: TestClient, add_ip: Any) -> None:
    created = add_ip("45.155.205.233", notes="original", tags=["ssh"])
    response = client.patch(f"/ips/{created['id']}", json={"status": "investigating"})
    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "investigating"
    assert body["notes"] == "original" and body["tags"] == ["ssh"]
    assert body["updated_at"] >= created["updated_at"]
    assert body["risk_score"] == created["risk_score"]  # enrichment untouched


def test_patch_can_clear_notes_and_tags(client: TestClient, add_ip: Any) -> None:
    created = add_ip("45.155.205.233", notes="n", tags=["a"])
    body = client.patch(f"/ips/{created['id']}", json={"notes": None, "tags": []}).json()
    assert body["notes"] is None and body["tags"] == []


def test_patch_validation(client: TestClient, add_ip: Any) -> None:
    entry_id = add_ip("8.8.8.8")["id"]
    assert_error(client.patch(f"/ips/{entry_id}", json={"status": None}), 422, "validation_error")
    assert_error(client.patch(f"/ips/{entry_id}", json={}), 422, "validation_error")
    assert_error(client.patch(f"/ips/{entry_id}", json={"ip_address": "1.1.1.1"}), 422, "validation_error")
    assert_error(client.patch(f"/ips/{entry_id}", json={"status": "deleted"}), 422, "validation_error")
    assert_error(client.patch("/ips/999", json={"status": "blocked"}), 404, "not_found")


# --- PUT /ips/{id} -----------------------------------------------------------
def test_put_replaces_all_editable_fields(client: TestClient, add_ip: Any) -> None:
    created = add_ip("45.155.205.233", notes="old", tags=["old"])
    body = client.put(
        f"/ips/{created['id']}", json={"status": "cleared", "notes": None, "tags": ["false-positive"]}
    ).json()
    assert (body["status"], body["notes"], body["tags"]) == ("cleared", None, ["false-positive"])
    assert body["ip_address"] == created["ip_address"]


def test_put_requires_every_field(client: TestClient, add_ip: Any) -> None:
    entry_id = add_ip("8.8.8.8")["id"]
    error = assert_error(client.put(f"/ips/{entry_id}", json={"status": "blocked"}), 422, "validation_error")
    assert {d["field"] for d in error["details"]} == {"notes", "tags"}
    assert_error(client.put("/ips/999", json={"status": "blocked", "notes": None, "tags": []}), 404, "not_found")


# --- DELETE /ips/{id} --------------------------------------------------------
def test_delete(client: TestClient, add_ip: Any) -> None:
    entry_id = add_ip("8.8.8.8")["id"]
    response = client.delete(f"/ips/{entry_id}")
    assert response.status_code == 204 and response.content == b""
    assert_error(client.get(f"/ips/{entry_id}"), 404, "not_found")
    assert_error(client.delete(f"/ips/{entry_id}"), 404, "not_found")


def test_deleted_ids_are_not_reused(client: TestClient, add_ip: Any) -> None:
    first = add_ip("8.8.8.8")
    client.delete(f"/ips/{first['id']}")
    assert add_ip("1.1.1.1")["id"] != first["id"]


# --- POST /ips/{id}/refresh --------------------------------------------------
def test_refresh_bypasses_cache_and_rescores(
    client: TestClient, add_ip: Any, fake_client: FakeAbuseIPDBClient
) -> None:
    created = add_ip("45.155.205.233")
    fake_client.responses["45.155.205.233"] = {
        "abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0, "lastReportedAt": None,
        "isTor": False, "isWhitelisted": False, "countryCode": "RU", "isp": "x", "domain": "x", "usageType": "x",
    }
    response = client.post(f"/ips/{created['id']}/refresh")
    assert response.status_code == 200
    body = response.json()
    assert fake_client.calls == ["45.155.205.233", "45.155.205.233"]
    assert body["risk_score"] == 0 and body["risk_tier"] == "Low"
    assert body["last_checked_at"] >= created["last_checked_at"]


def test_refresh_rate_limited_keeps_old_data(client: TestClient, add_ip: Any, fake_client: FakeAbuseIPDBClient) -> None:
    created = add_ip("45.155.205.233")
    fake_client.error = RateLimitedError(30)
    assert_error(client.post(f"/ips/{created['id']}/refresh"), 429, "rate_limited")
    assert client.get(f"/ips/{created['id']}").json()["risk_score"] == created["risk_score"]


def test_refresh_missing(client: TestClient) -> None:
    assert_error(client.post("/ips/999/refresh"), 404, "not_found")


# --- POST /ips/bulk ----------------------------------------------------------
def test_bulk_add_reports_each_ip(client: TestClient, add_ip: Any) -> None:
    existing = add_ip("8.8.8.8")
    response = client.post(
        "/ips/bulk",
        json={
            "ips": ["185.220.101.1", "8.8.8.8", "garbage", "10.0.0.1", "193.32.162.157", "185.220.101.1"],
            "tags": ["batch"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert [e["ip_address"] for e in body["added"]] == ["185.220.101.1", "193.32.162.157"]
    assert all(e["tags"] == ["batch"] for e in body["added"])
    assert body["already_exists"] == [{"ip_address": "8.8.8.8", "id": existing["id"]}]
    assert [r["input"] for r in body["rejected"]] == ["garbage", "10.0.0.1"]
    assert body["summary"] == {
        "submitted": 6, "added": 2, "already_exists": 1, "rejected": 2, "enrichment_failed": 0
    }


def test_bulk_size_limit(client: TestClient) -> None:
    ips = [f"8.8.8.{i}" for i in range(11)]  # test settings allow 10
    error = assert_error(client.post("/ips/bulk", json={"ips": ips}), 413, "payload_too_large")
    assert "maximum per request is 10" in error["message"]


def test_bulk_empty_list_rejected(client: TestClient) -> None:
    assert_error(client.post("/ips/bulk", json={"ips": []}), 422, "validation_error")


def test_bulk_rate_limit_still_saves_unscored_entries(
    client: TestClient, fake_client: FakeAbuseIPDBClient
) -> None:
    fake_client.error = RateLimitedError(60)
    fake_client.fail_for = {"193.32.162.157"}
    body = client.post("/ips/bulk", json={"ips": ["185.220.101.1", "193.32.162.157"]}).json()
    assert body["summary"]["added"] == 2 and body["summary"]["enrichment_failed"] == 1
    failed = body["enrichment_failed"][0]
    assert failed["ip_address"] == "193.32.162.157" and failed["id"] is not None
    assert "rate limit" in failed["reason"]
    unscored = client.get(f"/ips/{failed['id']}").json()
    assert unscored["risk_score"] is None and unscored["risk_tier"] is None
    # ...and once the limit clears, refresh fills it in
    fake_client.error = None
    assert client.post(f"/ips/{failed['id']}/refresh").json()["risk_tier"] == "Critical"
