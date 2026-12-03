"""Enrichment: fetch AbuseIPDB data (through the cache) and apply it to watchlist entries."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import Settings
from app.models import EnrichmentCache
from app.services.abuseipdb import AbuseIPDBClient

logger = logging.getLogger(__name__)


@dataclass
class LookupResult:
    data: dict[str, Any]
    fetched_at: datetime
    from_cache: bool


def lookup(
    db: Session,
    client: AbuseIPDBClient,
    settings: Settings,
    ip: str,
    force_refresh: bool = False,
) -> LookupResult:
    """Return AbuseIPDB data for ``ip``, using the cache when it is fresh enough.

    A cached response is reused if it was fetched less than ``CACHE_TTL_HOURS``
    ago *and* in the same mode (demo data is never served as live data, or the
    reverse). ``force_refresh=True`` skips the cache (used by POST /ips/{id}/refresh).
    The new response is written to the cache but not committed: the caller commits.
    """
    now = datetime.now(timezone.utc)
    cached = db.get(EnrichmentCache, ip)
    if (
        not force_refresh
        and cached is not None
        and cached.mode == client.mode
        and now - cached.fetched_at < timedelta(hours=settings.cache_ttl_hours)
    ):
        logger.debug("Cache hit for %s (fetched %s)", ip, cached.fetched_at.isoformat())
        return LookupResult(data=cached.raw_response, fetched_at=cached.fetched_at, from_cache=True)

    data = client.check(ip)
    if cached is None:
        db.add(EnrichmentCache(ip_address=ip, raw_response=data, fetched_at=now, mode=client.mode))
    else:
        cached.raw_response = data
        cached.fetched_at = now
        cached.mode = client.mode
    return LookupResult(data=data, fetched_at=now, from_cache=False)
