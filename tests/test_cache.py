"""Tests for the enrichment cache (app/services/enrichment.py: lookup)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import Settings
from app.models import EnrichmentCache
from app.services.enrichment import lookup
from tests.conftest import FakeAbuseIPDBClient

IP = "45.155.205.233"


def test_second_lookup_within_ttl_uses_cache(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    first = lookup(db, fake_client, settings, IP)
    db.commit()
    second = lookup(db, fake_client, settings, IP)
    assert not first.from_cache and second.from_cache
    assert fake_client.calls == [IP]
    assert second.data == first.data


def test_expired_cache_is_refetched(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    lookup(db, fake_client, settings, IP)
    db.commit()
    row = db.get(EnrichmentCache, IP)
    assert row is not None
    row.fetched_at = datetime.now(timezone.utc) - timedelta(hours=25)
    db.commit()
    result = lookup(db, fake_client, settings, IP)
    assert not result.from_cache
    assert fake_client.calls == [IP, IP]


def test_force_refresh_skips_cache(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    lookup(db, fake_client, settings, IP)
    db.commit()
    assert not lookup(db, fake_client, settings, IP, force_refresh=True).from_cache
    assert len(fake_client.calls) == 2


def test_ttl_is_configurable(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    no_cache = settings.model_copy(update={"cache_ttl_hours": 0})
    lookup(db, fake_client, no_cache, IP)
    db.commit()
    lookup(db, fake_client, no_cache, IP)
    assert len(fake_client.calls) == 2


def test_cache_from_other_mode_not_reused(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    lookup(db, fake_client, settings, IP)  # stored as "demo"
    db.commit()
    fake_client.mode = "live"
    assert not lookup(db, fake_client, settings, IP).from_cache
    db.commit()
    assert db.get(EnrichmentCache, IP).mode == "live"  # type: ignore[union-attr]


def test_failed_lookup_does_not_poison_cache(db: Session, settings: Settings, fake_client: FakeAbuseIPDBClient) -> None:
    from app.errors import RateLimitedError

    fake_client.error = RateLimitedError(60)
    try:
        lookup(db, fake_client, settings, IP)
    except RateLimitedError:
        pass
    db.commit()
    assert db.get(EnrichmentCache, IP) is None
