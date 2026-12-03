"""Enrichment: fetch AbuseIPDB data (through the cache) and apply it to watchlist entries."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import Settings
from app.models import EnrichmentCache, RiskTier, WatchlistEntry
from app.risk import compute_risk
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


def parse_timestamp(value: Any) -> datetime | None:
    """Parse AbuseIPDB's ISO-8601 timestamps (e.g. '2026-12-01T03:22:47+00:00')."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("Could not parse lastReportedAt value %r", value)
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _opt_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _opt_str(value: Any, max_len: int) -> str | None:
    return str(value)[:max_len] if value not in (None, "") else None


def apply_enrichment(entry: WatchlistEntry, result: LookupResult) -> None:
    """Copy the useful AbuseIPDB fields onto ``entry`` and recompute its risk score."""
    data = result.data
    entry.abuse_confidence_score = _opt_int(data.get("abuseConfidenceScore"))
    entry.total_reports = _opt_int(data.get("totalReports"))
    entry.num_distinct_users = _opt_int(data.get("numDistinctUsers"))
    entry.last_reported_at = parse_timestamp(data.get("lastReportedAt"))
    entry.country_code = _opt_str(data.get("countryCode"), 8)
    entry.isp = _opt_str(data.get("isp"), 255)
    entry.domain = _opt_str(data.get("domain"), 255)
    entry.usage_type = _opt_str(data.get("usageType"), 128)
    entry.is_tor = bool(data.get("isTor")) if data.get("isTor") is not None else None
    entry.is_whitelisted = bool(data.get("isWhitelisted")) if data.get("isWhitelisted") is not None else None

    risk = compute_risk(
        abuse_confidence_score=entry.abuse_confidence_score,
        total_reports=entry.total_reports,
        num_distinct_users=entry.num_distinct_users,
        last_reported_at=entry.last_reported_at,
        is_tor=entry.is_tor,
        is_whitelisted=entry.is_whitelisted,
    )
    entry.risk_score = risk.score
    entry.risk_tier = RiskTier(risk.tier)
    entry.risk_reasons = risk.reasons
    entry.last_checked_at = result.fetched_at


def enrich_entry(
    db: Session,
    client: AbuseIPDBClient,
    settings: Settings,
    entry: WatchlistEntry,
    force_refresh: bool = False,
) -> LookupResult:
    """Look up ``entry.ip_address`` (cache-aware) and update the entry in place."""
    result = lookup(db, client, settings, entry.ip_address, force_refresh=force_refresh)
    apply_enrichment(entry, result)
    logger.info(
        "Enriched %s: score=%s tier=%s cached=%s",
        entry.ip_address, entry.risk_score, entry.risk_tier.value if entry.risk_tier else None, result.from_cache,
    )
    return result
