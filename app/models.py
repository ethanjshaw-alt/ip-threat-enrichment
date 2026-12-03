"""ORM models (database tables)."""

from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Enum, Float, Integer, String, Text
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator[datetime]):
    """Store datetimes as UTC and always return timezone-aware values.

    SQLite has no timezone support, so without this, values read back would be
    "naive" and could be confused with local time.
    """

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc)


class Status(str, enum.Enum):
    """Analyst workflow status of a watchlist entry."""

    new = "new"
    investigating = "investigating"
    blocked = "blocked"
    cleared = "cleared"


class Source(str, enum.Enum):
    """How the IP got onto the watchlist."""

    manual = "manual"
    log_import = "log_import"


class RiskTier(str, enum.Enum):
    Low = "Low"
    Medium = "Medium"
    High = "High"
    Critical = "Critical"


class WatchlistEntry(Base):
    """One IP address the analyst is tracking, plus its latest enrichment and risk score."""

    __tablename__ = "watchlist_entries"
    # AUTOINCREMENT: ids of deleted entries are never reused, so an old id in a ticket
    # or note can't silently start pointing at a different IP.
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True)

    # Analyst-editable fields
    status: Mapped[Status] = mapped_column(Enum(Status, native_enum=False), default=Status.new)
    notes: Mapped[str | None] = mapped_column(Text, default=None)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    source: Mapped[Source] = mapped_column(Enum(Source, native_enum=False), default=Source.manual)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    # Latest AbuseIPDB enrichment
    abuse_confidence_score: Mapped[int | None] = mapped_column(Integer, default=None)
    total_reports: Mapped[int | None] = mapped_column(Integer, default=None)
    num_distinct_users: Mapped[int | None] = mapped_column(Integer, default=None)
    last_reported_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    country_code: Mapped[str | None] = mapped_column(String(8), default=None)
    isp: Mapped[str | None] = mapped_column(String(255), default=None)
    domain: Mapped[str | None] = mapped_column(String(255), default=None)
    usage_type: Mapped[str | None] = mapped_column(String(128), default=None)
    is_tor: Mapped[bool | None] = mapped_column(Boolean, default=None)
    is_whitelisted: Mapped[bool | None] = mapped_column(Boolean, default=None)

    # Computed risk (see app/risk.py)
    risk_score: Mapped[float | None] = mapped_column(Float, default=None, index=True)
    risk_tier: Mapped[RiskTier | None] = mapped_column(
        Enum(RiskTier, native_enum=False), default=None, index=True
    )
    risk_reasons: Mapped[list[str]] = mapped_column(JSON, default=list)
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    def __repr__(self) -> str:
        return f"<WatchlistEntry id={self.id} ip={self.ip_address} tier={self.risk_tier}>"


class EnrichmentCache(Base):
    """Raw AbuseIPDB responses, keyed by IP, so repeat lookups don't spend API quota.

    Kept separate from the watchlist so that deleting and re-adding an IP, or seeing
    the same IP in several log imports, still hits the cache.
    """

    __tablename__ = "enrichment_cache"

    ip_address: Mapped[str] = mapped_column(String(45), primary_key=True)
    raw_response: Mapped[dict[str, Any]] = mapped_column(JSON)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # "live" or "demo" - so switching modes doesn't serve demo data as live data.
    mode: Mapped[str] = mapped_column(String(8), default="live")
