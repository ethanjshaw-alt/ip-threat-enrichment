"""Pydantic request and response models.

Input models use ``extra="forbid"`` so unexpected fields are rejected instead of
silently ignored, and every free-text field has a length limit.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from app.models import RiskTier, Source, Status
from app.validation import parse_public_ip

MAX_NOTES_LENGTH = 2000
MAX_TAGS = 20
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")


def validate_tags(tags: list[str]) -> list[str]:
    """Normalise tags: lowercase, trimmed, de-duplicated (order kept), restricted charset."""
    if len(tags) > MAX_TAGS:
        raise ValueError(f"Too many tags: at most {MAX_TAGS} are allowed.")
    cleaned: list[str] = []
    for tag in tags:
        t = tag.strip().lower()
        if not _TAG_RE.fullmatch(t):
            raise ValueError(
                f"Invalid tag '{tag}': tags are 1-32 characters of letters, digits, '_', '.', ':' or '-'."
            )
        if t not in cleaned:
            cleaned.append(t)
    return cleaned


PublicIP = Annotated[str, AfterValidator(parse_public_ip)]
Tags = Annotated[list[str], Field(max_length=MAX_TAGS), AfterValidator(validate_tags)]
Notes = Annotated[str | None, Field(max_length=MAX_NOTES_LENGTH)]


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------
class IPCreate(StrictInput):
    """Body for POST /ips."""

    ip_address: PublicIP = Field(examples=["185.220.101.1"])
    status: Status = Status.new
    notes: Notes = Field(default=None, examples=["Seen brute-forcing SSH on bastion-01"])
    tags: Tags = Field(default_factory=list, examples=[["ssh", "bruteforce"]])


class IPPatch(StrictInput):
    """Body for PATCH /ips/{id}: only the fields you send are changed."""

    status: Status | None = None
    notes: Notes = None  # send null to clear the notes
    tags: Tags | None = None

    @model_validator(mode="after")
    def _no_null_status_or_tags(self) -> "IPPatch":
        if "status" in self.model_fields_set and self.status is None:
            raise ValueError("'status' cannot be null.")
        if "tags" in self.model_fields_set and self.tags is None:
            raise ValueError("'tags' cannot be null; send [] to clear all tags.")
        if not self.model_fields_set:
            raise ValueError("Provide at least one of: status, notes, tags.")
        return self


class IPReplace(StrictInput):
    """Body for PUT /ips/{id}: every editable field must be supplied (notes may be null)."""

    status: Status
    notes: Notes
    tags: Tags


class BulkCreate(StrictInput):
    """Body for POST /ips/bulk. IPs are validated one by one so a bad entry doesn't fail the batch.

    The maximum list length is enforced by the endpoint (configurable via MAX_BULK_IPS).
    """

    ips: list[Annotated[str, Field(max_length=100)]] = Field(
        min_length=1, examples=[["185.220.101.1", "45.155.205.233", "8.8.8.8"]]
    )
    status: Status = Status.new
    notes: Notes = None
    tags: Tags = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Responses
# ---------------------------------------------------------------------------
class WatchlistEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    status: Status
    notes: str | None
    tags: list[str]
    source: Source
    created_at: datetime
    updated_at: datetime

    abuse_confidence_score: int | None
    total_reports: int | None
    num_distinct_users: int | None
    last_reported_at: datetime | None
    country_code: str | None
    isp: str | None
    domain: str | None
    usage_type: str | None
    is_tor: bool | None
    is_whitelisted: bool | None

    risk_score: float | None
    risk_tier: RiskTier | None
    risk_reasons: list[str]
    last_checked_at: datetime | None


class WatchlistPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[WatchlistEntryOut]


class ExistingIP(BaseModel):
    ip_address: str
    id: int


class RejectedIP(BaseModel):
    input: str
    reason: str


class FailedEnrichment(BaseModel):
    ip_address: str
    id: int | None = None
    reason: str


class BulkResult(BaseModel):
    """Per-IP outcome of a bulk add or log import."""

    added: list[WatchlistEntryOut]
    already_exists: list[ExistingIP]
    rejected: list[RejectedIP]
    enrichment_failed: list[FailedEnrichment] = Field(
        default_factory=list,
        description="Added, but not enriched (e.g. AbuseIPDB rate limit). Use POST /ips/{id}/refresh later.",
    )
    summary: dict[str, int]


class LogImportResult(BulkResult):
    filename: str | None
    lines_scanned: int
    unique_ips_found: int
    truncated: bool = Field(description="True if more IPs were found than MAX_IPS_PER_IMPORT allows.")


class TopIP(BaseModel):
    id: int
    ip_address: str
    risk_score: float | None
    risk_tier: RiskTier | None
    status: Status


class StatsOut(BaseModel):
    total_entries: int
    by_tier: dict[str, int]
    by_status: dict[str, int]
    by_source: dict[str, int]
    average_risk_score: float | None
    top_riskiest: list[TopIP]
