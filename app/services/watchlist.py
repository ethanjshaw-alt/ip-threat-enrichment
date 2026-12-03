"""Watchlist operations shared by the single-add, bulk-add and log-import endpoints."""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.errors import AppError, ConflictError
from app.models import Source, Status, WatchlistEntry
from app.schemas import BulkResult, ExistingIP, FailedEnrichment, RejectedIP, WatchlistEntryOut
from app.services.abuseipdb import AbuseIPDBClient
from app.services.enrichment import enrich_entry
from app.validation import InvalidIPError, parse_public_ip

logger = logging.getLogger(__name__)


def find_by_ip(db: Session, ip: str) -> WatchlistEntry | None:
    return db.scalars(select(WatchlistEntry).where(WatchlistEntry.ip_address == ip)).first()


def add_one(
    db: Session,
    client: AbuseIPDBClient,
    settings: Settings,
    ip: str,
    *,
    status: Status = Status.new,
    notes: str | None = None,
    tags: list[str] | None = None,
    source: Source = Source.manual,
) -> WatchlistEntry:
    """Add a single (already validated) IP and enrich it. All-or-nothing.

    Raises ConflictError if the IP is already on the watchlist, and lets
    RateLimitedError / UpstreamError propagate so nothing half-finished is saved.
    """
    existing = find_by_ip(db, ip)
    if existing is not None:
        raise ConflictError(f"{ip} is already on the watchlist.", details={"id": existing.id})

    entry = WatchlistEntry(ip_address=ip, status=status, notes=notes, tags=list(tags or []), source=source)
    try:
        enrich_entry(db, client, settings, entry)
    except AppError:
        db.rollback()
        raise
    db.add(entry)
    db.commit()
    db.refresh(entry)
    logger.info("Added %s to watchlist (id=%d, source=%s)", ip, entry.id, source.value)
    return entry


def add_many(
    db: Session,
    client: AbuseIPDBClient,
    settings: Settings,
    raw_ips: list[str],
    *,
    status: Status = Status.new,
    notes: str | None = None,
    tags: list[str] | None = None,
    source: Source = Source.manual,
) -> BulkResult:
    """Validate, de-duplicate, add and enrich a list of IPs. Best effort, per-IP results.

    - Invalid / non-public inputs go to ``rejected`` with the reason.
    - IPs already on the watchlist go to ``already_exists``.
    - New IPs are added. If enrichment fails for one (e.g. AbuseIPDB rate limit),
      the entry is still saved *without* a risk score and listed under
      ``enrichment_failed``, so no IP from a log is lost; use POST /ips/{id}/refresh later.
    """
    rejected: list[RejectedIP] = []
    already: list[ExistingIP] = []
    added: list[WatchlistEntry] = []
    failed: list[FailedEnrichment] = []

    # Validate and de-duplicate while keeping the input order.
    valid: list[str] = []
    seen: set[str] = set()
    for raw in raw_ips:
        try:
            ip = parse_public_ip(raw)
        except InvalidIPError as exc:
            rejected.append(RejectedIP(input=raw[:100], reason=str(exc)))
            continue
        if ip not in seen:
            seen.add(ip)
            valid.append(ip)

    for ip in valid:
        existing = find_by_ip(db, ip)
        if existing is not None:
            already.append(ExistingIP(ip_address=ip, id=existing.id))
            continue

        entry = WatchlistEntry(ip_address=ip, status=status, notes=notes, tags=list(tags or []), source=source)
        db.add(entry)
        try:
            enrich_entry(db, client, settings, entry)
        except AppError as exc:
            logger.warning("Enrichment failed for %s during bulk add: %s", ip, exc.message)
            failed.append(FailedEnrichment(ip_address=ip, reason=exc.message))
        db.commit()  # commit per IP so progress is kept even if a later IP fails
        db.refresh(entry)
        added.append(entry)

    for f in failed:
        f.id = next(e.id for e in added if e.ip_address == f.ip_address)

    logger.info(
        "Bulk add (%s): %d added, %d existing, %d rejected, %d enrichment failures",
        source.value, len(added), len(already), len(rejected), len(failed),
    )
    return BulkResult(
        added=[WatchlistEntryOut.model_validate(e) for e in added],
        already_exists=already,
        rejected=rejected,
        enrichment_failed=failed,
        summary={
            "submitted": len(raw_ips),
            "added": len(added),
            "already_exists": len(already),
            "rejected": len(rejected),
            "enrichment_failed": len(failed),
        },
    )
