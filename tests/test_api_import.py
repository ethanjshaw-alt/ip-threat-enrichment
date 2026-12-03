"""API tests for POST /import/log."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.routers.imports import _safe_filename
from tests.conftest import FakeAbuseIPDBClient
from tests.test_api_ips import assert_error

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def upload(client: TestClient, content: bytes, filename: str = "auth.log", **form: str):  # type: ignore[no-untyped-def]
    return client.post("/import/log", files={"file": (filename, content, "text/plain")}, data=form)


def test_import_auth_log_sample(client: TestClient, settings) -> None:  # type: ignore[no-untyped-def]
    settings.max_upload_bytes = 1_000_000
    content = (SAMPLES / "auth.log").read_bytes()
    response = upload(client, content, tags="ssh, Bastion-01")
    assert response.status_code == 200, response.text
    body = response.json()
    added = {e["ip_address"]: e for e in body["added"]}
    assert {"45.155.205.233", "193.32.162.157", "185.220.101.1", "2a06:4880:1000::b"} <= set(added)
    assert all(e["source"] == "log_import" for e in added.values())
    assert all(e["tags"] == ["ssh", "bastion-01"] for e in added.values())
    assert added["45.155.205.233"]["notes"] == "Imported from auth.log"
    assert added["185.220.101.1"]["risk_tier"] == "Critical"
    # private / loopback IPs are reported, not added
    assert {r["input"] for r in body["rejected"]} == {"10.20.0.15", "192.168.1.50", "127.0.0.1"}
    assert body["filename"] == "auth.log"
    assert body["lines_scanned"] == 16
    assert body["unique_ips_found"] == len(added) + 3
    assert body["truncated"] is False


def test_import_marks_existing_ips(client: TestClient, add_ip) -> None:  # type: ignore[no-untyped-def]
    existing = add_ip("45.155.205.233")
    body = upload(client, b"Failed password for root from 45.155.205.233 port 22\nfrom 8.8.8.8").json()
    assert body["already_exists"] == [{"ip_address": "45.155.205.233", "id": existing["id"]}]
    assert [e["ip_address"] for e in body["added"]] == ["8.8.8.8"]


def test_import_uses_cache(client: TestClient, fake_client: FakeAbuseIPDBClient) -> None:
    upload(client, b"from 45.155.205.233")
    client.delete("/ips/1")
    upload(client, b"from 45.155.205.233")
    assert fake_client.calls == ["45.155.205.233"]


def test_import_file_too_large(client: TestClient) -> None:
    error = assert_error(upload(client, b"8.8.8.8\n" * 600), 413, "payload_too_large")  # > 4096 bytes
    assert "4096" in error["message"]


def test_import_binary_file_rejected(client: TestClient) -> None:
    assert_error(upload(client, b"\x7fELF\x00\x01\x02", filename="malware.bin"), 415, "unsupported_media_type")


def test_import_requires_file(client: TestClient) -> None:
    assert_error(client.post("/import/log"), 422, "validation_error")


def test_import_bad_tags(client: TestClient) -> None:
    assert_error(upload(client, b"8.8.8.8", tags="ok,not ok"), 422, "validation_error")


def test_import_with_no_ips(client: TestClient) -> None:
    body = upload(client, b"just some text\nno addresses here\n").json()
    assert body["unique_ips_found"] == 0 and body["added"] == []


def test_import_limit_truncates(client: TestClient, settings) -> None:  # type: ignore[no-untyped-def]
    settings.max_ips_per_import = 3
    content = "\n".join(f"from 45.{i}.1.1" for i in range(1, 6)).encode()
    body = upload(client, content).json()
    assert body["truncated"] is True
    assert len(body["added"]) == 3
    assert sum("MAX_IPS_PER_IMPORT" in r["reason"] for r in body["rejected"]) == 2


def test_import_filename_path_stripped(client: TestClient) -> None:
    body = upload(client, b"from 8.8.8.8", filename="../../etc/evil.log").json()
    assert body["filename"] == "evil.log"
    assert body["added"][0]["notes"] == "Imported from evil.log"


def test_safe_filename_helper() -> None:
    # path components and control characters are removed, length is capped
    assert _safe_filename("..\\..\\windows\\evil\x07\n.log") == "evil.log"
    assert _safe_filename("") is None
    assert len(_safe_filename("a" * 500) or "") == 100
