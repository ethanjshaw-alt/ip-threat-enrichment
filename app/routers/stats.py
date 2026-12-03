"""GET /stats - watchlist summary for triage."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RiskTier, Source, Status, WatchlistEntry
from app.schemas import StatsOut, TopIP

router = APIRouter(tags=["stats"])


@router.get("/stats", response_model=StatsOut, summary="Counts by tier/status and the riskiest IPs")
def stats(
    db: Annotated[Session, Depends(get_db)],
    top: Annotated[int, Query(ge=1, le=50, description="How many top-risk IPs to return")] = 10,
) -> StatsOut:
    def counts(column) -> dict[object, int]:  # type: ignore[no-untyped-def]
        return dict(db.execute(select(column, func.count()).group_by(column)).all())  # type: ignore[arg-type]

    tier_counts = counts(WatchlistEntry.risk_tier)
    status_counts = counts(WatchlistEntry.status)
    source_counts = counts(WatchlistEntry.source)

    # Always list every tier/status (with 0s) so the response shape is predictable.
    by_tier = {t.value: tier_counts.get(t, 0) for t in RiskTier}
    by_tier["Unscored"] = tier_counts.get(None, 0)
    by_status = {s.value: status_counts.get(s, 0) for s in Status}
    by_source = {s.value: source_counts.get(s, 0) for s in Source}

    avg = db.scalar(select(func.avg(WatchlistEntry.risk_score)))
    top_rows = db.scalars(
        select(WatchlistEntry)
        .where(WatchlistEntry.risk_score.is_not(None))
        .order_by(WatchlistEntry.risk_score.desc(), WatchlistEntry.id)
        .limit(top)
    )
    return StatsOut(
        total_entries=db.scalar(select(func.count(WatchlistEntry.id))) or 0,
        by_tier=by_tier,
        by_status=by_status,
        by_source=by_source,
        average_risk_score=round(avg, 1) if avg is not None else None,
        top_riskiest=[TopIP.model_validate(e, from_attributes=True) for e in top_rows],
    )
