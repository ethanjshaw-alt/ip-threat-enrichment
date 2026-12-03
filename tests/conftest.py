"""Shared pytest fixtures.

Every test gets:
- a brand-new temporary SQLite database (nothing touches ip_threat.db),
- settings that ignore any local .env file (so tests never see a real API key),
- a fake AbuseIPDB client, so tests need no API key and no internet access.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, get_settings
from app.database import get_db, init_db, make_engine
from app.main import app
from app.services.abuseipdb import DemoAbuseIPDBClient, get_abuseipdb_client


class FakeAbuseIPDBClient:
    """Test double for the AbuseIPDB client.

    - Records every IP it is asked about in ``calls`` (to test caching).
    - Returns a canned response from ``responses`` if one is set for the IP,
      otherwise falls back to the offline demo data.
    - Raises ``error`` (if set) instead, e.g. a RateLimitedError to test 429 handling.
      ``fail_for`` limits the error to specific IPs.
    """

    mode = "demo"

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.responses: dict[str, dict[str, Any]] = {}
        self.error: Exception | None = None
        self.fail_for: set[str] | None = None
        self._demo = DemoAbuseIPDBClient()

    def check(self, ip: str) -> dict[str, Any]:
        self.calls.append(ip)
        if self.error is not None and (self.fail_for is None or ip in self.fail_for):
            raise self.error
        if ip in self.responses:
            return dict(self.responses[ip])
        return self._demo.check(ip)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        abuseipdb_api_key=None,
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        cache_ttl_hours=24,
        max_bulk_ips=10,
        max_upload_bytes=4096,
        max_ips_per_import=50,
    )


@pytest.fixture
def session_factory(settings: Settings) -> Iterator[sessionmaker[Session]]:
    engine = make_engine(settings.database_url)
    init_db(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def db(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    session = session_factory()
    yield session
    session.close()


@pytest.fixture
def fake_client() -> FakeAbuseIPDBClient:
    return FakeAbuseIPDBClient()


@pytest.fixture
def client(
    settings: Settings, session_factory: sessionmaker[Session], fake_client: FakeAbuseIPDBClient
) -> Iterator[TestClient]:
    """FastAPI TestClient wired to the temp DB, test settings and fake AbuseIPDB client."""

    def _get_db() -> Iterator[Session]:
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_abuseipdb_client] = lambda: fake_client
    # Not used as a context manager, so the app's startup hook (which would create the
    # real ip_threat.db) does not run.
    test_client = TestClient(app, raise_server_exceptions=False)
    yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def add_ip(client: TestClient):  # type: ignore[no-untyped-def]
    """Helper: POST /ips and return the JSON body (asserting success)."""

    def _add(ip: str, **extra: Any) -> dict[str, Any]:
        response = client.post("/ips", json={"ip_address": ip, **extra})
        assert response.status_code == 201, response.text
        return response.json()

    return _add
