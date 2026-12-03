"""Watchlist CRUD endpoints under /ips."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.errors import AppError, NotFoundError
from app.models import RiskTier, Source, Status, WatchlistEntry
from app.schemas import (
    BulkCreate,
    BulkResult,
    IPCreate,
    IPPatch,
    IPReplace,
    WatchlistEntryOut,
    WatchlistPage,
)
from app.services.abuseipdb import AbuseIPDBClient, get_abuseipdb_client
from app.services.enrichment import enrich_entry
from app.services.watchlist import add_many, add_one

router = APIRouter(prefix="/ips", tags=["watchlist"])

DB = Annotated[Session, Depends(get_db)]
Client = Annotated[AbuseIPDBClient, Depends(get_abuseipdb_client)]
Config = Annotated[Settings, Depends(get_settings)]

SORT_COLUMNS = {
    "risk_score": WatchlistEntry.risk_score,
    "created_at": WatchlistEntry.created_at,
    "updated_at": WatchlistEntry.updated_at,
    "last_checked_at": WatchlistEntry.last_checked_at,
    "ip_address": WatchlistEntry.ip_address,
    "abuse_confidence_score": WatchlistEntry.abuse_confidence_score,
}
_TAG_FILTER_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")


def _get_entry(db: Session, entry_id: int) -> WatchlistEntry:
    entry = db.get(WatchlistEntry, entry_id)
    if entry is None:
        raise NotFoundError(f"Watchlist entry {entry_id} not found.")
    return entry


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=WatchlistEntryOut,
    summary="Add an IP (validated, then enriched)",
    responses={409: {"description": "IP already on the watchlist"}, 429: {"description": "AbuseIPDB rate limit"}},
)
def create_ip(body: IPCreate, db: DB, client: Client, settings: Config) -> WatchlistEntry:
    return add_one(
        db, client, settings, body.ip_address, status=body.status, notes=body.notes, tags=body.tags
    )


@router.get("", response_model=WatchlistPage, summary="List watchlist entries (filter, sort, paginate)")
def list_ips(
    db: DB,
    risk_tier: Annotated[RiskTier | None, Query(description="Only this tier")] = None,
    status_: Annotated[Status | None, Query(alias="status", description="Only this status")] = None,
    source: Annotated[Source | None, Query(description="Only this source")] = None,
    min_score: Annotated[float | None, Query(ge=0, le=100, description="Minimum risk score")] = None,
    tag: Annotated[str | None, Query(max_length=32, description="Only entries with this tag")] = None,
    sort_by: Annotated[Literal[tuple(SORT_COLUMNS)], Query()] = "risk_score",  # type: ignore[valid-type]
    order: Annotated[Literal["asc", "desc"], Query()] = "desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> WatchlistPage:
    query = select(WatchlistEntry)
    if risk_tier is not None:
        query = query.where(WatchlistEntry.risk_tier == risk_tier)
    if status_ is not None:
        query = query.where(WatchlistEntry.status == status_)
    if source is not None:
        query = query.where(WatchlistEntry.source == source)
    if min_score is not None:
        query = query.where(WatchlistEntry.risk_score >= min_score)
    if tag is not None:
        tag = tag.strip().lower()
        if not _TAG_FILTER_RE.fullmatch(tag):
            raise AppError(422, "validation_error", f"Invalid tag filter '{tag}'.")
        # Tags are stored as a JSON array; match the quoted tag inside it. The tag charset is
        # restricted, and '_' (a LIKE wildcard) is escaped, so this is an exact match.
        pattern = '%"' + tag.replace("_", r"\_") + '"%'
        query = query.where(cast(WatchlistEntry.tags, String).like(pattern, escape="\\"))

    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0

    column = SORT_COLUMNS[sort_by]
    ordering = column.asc() if order == "asc" else column.desc()
    # Unscored entries always go last; ties broken by id for stable pagination.
    query = query.order_by(column.is_(None), ordering, WatchlistEntry.id).limit(limit).offset(offset)
    items = [WatchlistEntryOut.model_validate(e) for e in db.scalars(query)]
    return WatchlistPage(total=total, limit=limit, offset=offset, items=items)


@router.post(
    "/bulk",
    response_model=BulkResult,
    summary="Add a list of IPs (per-IP results)",
    responses={413: {"description": "More IPs than MAX_BULK_IPS"}},
)
def bulk_create(body: BulkCreate, db: DB, client: Client, settings: Config) -> BulkResult:
    if len(body.ips) > settings.max_bulk_ips:
        raise AppError(
            413,
            "payload_too_large",
            f"Too many IPs: {len(body.ips)} submitted, the maximum per request is {settings.max_bulk_ips}.",
        )
    return add_many(db, client, settings, body.ips, status=body.status, notes=body.notes, tags=body.tags)


@router.get("/{entry_id}", response_model=WatchlistEntryOut, summary="Get one entry with full detail")
def get_ip(entry_id: int, db: DB) -> WatchlistEntry:
    return _get_entry(db, entry_id)


@router.patch("/{entry_id}", response_model=WatchlistEntryOut, summary="Update status, notes and/or tags")
def patch_ip(entry_id: int, body: IPPatch, db: DB) -> WatchlistEntry:
    entry = _get_entry(db, entry_id)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(entry, field, value)
    db.commit()
    db.refresh(entry)
    return entry


@router.put("/{entry_id}", response_model=WatchlistEntryOut, summary="Replace all editable fields")
def put_ip(entry_id: int, body: IPReplace, db: DB) -> WatchlistEntry:
    entry = _get_entry(db, entry_id)
    entry.status = body.status
    entry.notes = body.notes
    entry.tags = body.tags
    db.commit()
    db.refresh(entry)
    return entry


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove an entry")
def delete_ip(entry_id: int, db: DB) -> Response:
    entry = _get_entry(db, entry_id)
    db.delete(entry)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{entry_id}/refresh",
    response_model=WatchlistEntryOut,
    summary="Re-run enrichment, bypassing the cache",
    responses={429: {"description": "AbuseIPDB rate limit"}},
)
def refresh_ip(entry_id: int, db: DB, client: Client, settings: Config) -> WatchlistEntry:
    entry = _get_entry(db, entry_id)
    try:
        enrich_entry(db, client, settings, entry, force_refresh=True)
    except AppError:
        db.rollback()
        raise
    db.commit()
    db.refresh(entry)
    return entry
