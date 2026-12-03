"""Risk scoring: turn AbuseIPDB data into a 0-100 score, a tier, and plain-English reasons.

The score is a weighted sum of five factors. Each factor produces a value
between 0 and 1, which is multiplied by its weight from ``RISK_WEIGHTS`` in
``app/config.py`` (the weights add up to 100):

================== ======= ====================================================
Factor             Weight  How the 0-1 value is computed
================== ======= ====================================================
abuse_confidence   50      abuseConfidenceScore / 100
report_volume      15      log10(1 + reports) / log10(1 + 100), capped at 1.
                           Log scale: the first reports matter most, and
                           1,000 reports isn't 10x worse than 100.
distinct_reporters 15      distinct users / 50, capped at 1. Many independent
                           reporters means it isn't one noisy reporter.
recency            10      1 if last reported within 1 day, falling linearly
                           to 0 at 90 days (or never reported).
tor                10      1 if the IP is a Tor exit node, else 0.
================== ======= ====================================================

If AbuseIPDB marks the IP as whitelisted (known-good infrastructure), the
total is multiplied by ``WHITELIST_MULTIPLIER`` (0.25).

Tiers: Low < 25 <= Medium < 50 <= High < 75 <= Critical.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.config import (
    DISTINCT_REPORTERS_SATURATION,
    RECENCY_FULL_DAYS,
    RECENCY_ZERO_DAYS,
    REPORT_VOLUME_SATURATION,
    RISK_TIERS,
    RISK_WEIGHTS,
    WHITELIST_MULTIPLIER,
)


@dataclass
class RiskAssessment:
    score: float  # 0-100, one decimal place
    tier: str  # Low / Medium / High / Critical
    reasons: list[str]  # human-readable explanation of each factor
    breakdown: dict[str, float] = field(default_factory=dict)  # points per factor


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _pts(points: float) -> str:
    return f"(+{points:.1f} pts)"


def tier_for_score(score: float) -> str:
    for name, lower_bound in RISK_TIERS:
        if score >= lower_bound:
            return name
    return RISK_TIERS[-1][0]


def recency_factor(last_reported_at: datetime | None, now: datetime) -> tuple[float, float | None]:
    """Return (factor 0-1, age in days) for the last report time."""
    if last_reported_at is None:
        return 0.0, None
    if last_reported_at.tzinfo is None:
        last_reported_at = last_reported_at.replace(tzinfo=timezone.utc)
    age_days = max(0.0, (now - last_reported_at).total_seconds() / 86400)
    if age_days <= RECENCY_FULL_DAYS:
        return 1.0, age_days
    if age_days >= RECENCY_ZERO_DAYS:
        return 0.0, age_days
    return (RECENCY_ZERO_DAYS - age_days) / (RECENCY_ZERO_DAYS - RECENCY_FULL_DAYS), age_days


def _describe_age(age_days: float) -> str:
    whole_days = int(age_days)
    if whole_days == 0:
        return "Last reported less than a day ago"
    return f"Last reported {_plural(whole_days, 'day')} ago"


def compute_risk(
    abuse_confidence_score: int | None,
    total_reports: int | None,
    num_distinct_users: int | None,
    last_reported_at: datetime | None,
    is_tor: bool | None,
    is_whitelisted: bool | None = False,
    now: datetime | None = None,
) -> RiskAssessment:
    """Combine the AbuseIPDB fields into a 0-100 risk score with explanations.

    Missing values (None) are treated as 0 / False. ``now`` can be passed for
    reproducible results (tests); it defaults to the current UTC time.
    """
    now = now or datetime.now(timezone.utc)
    confidence = max(0, min(100, abuse_confidence_score or 0))
    reports = max(0, total_reports or 0)
    users = max(0, num_distinct_users or 0)

    breakdown: dict[str, float] = {}
    reasons: list[str] = []

    # 1. AbuseIPDB's own confidence that the IP is abusive.
    breakdown["abuse_confidence"] = RISK_WEIGHTS["abuse_confidence"] * confidence / 100
    reasons.append(f"AbuseIPDB confidence score {confidence}/100 {_pts(breakdown['abuse_confidence'])}")

    # 2. Report volume, on a log scale.
    volume = min(1.0, math.log10(1 + reports) / math.log10(1 + REPORT_VOLUME_SATURATION))
    breakdown["report_volume"] = RISK_WEIGHTS["report_volume"] * volume
    if reports:
        reasons.append(f"{_plural(reports, 'abuse report')} {_pts(breakdown['report_volume'])}")
    else:
        reasons.append("No abuse reports")

    # 3. Distinct reporters.
    distinct = min(1.0, users / DISTINCT_REPORTERS_SATURATION)
    breakdown["distinct_reporters"] = RISK_WEIGHTS["distinct_reporters"] * distinct
    if users:
        reasons.append(
            f"Reported by {_plural(users, 'distinct user')} {_pts(breakdown['distinct_reporters'])}"
        )

    # 4. Recency of the last report.
    recency, age_days = recency_factor(last_reported_at, now)
    breakdown["recency"] = RISK_WEIGHTS["recency"] * recency
    if age_days is not None:
        reasons.append(f"{_describe_age(age_days)} {_pts(breakdown['recency'])}")

    # 5. Tor exit node.
    breakdown["tor"] = RISK_WEIGHTS["tor"] if is_tor else 0.0
    if is_tor:
        reasons.append(f"Tor exit node {_pts(breakdown['tor'])}")

    score = sum(breakdown.values())

    if is_whitelisted:
        reduction = score * (1 - WHITELIST_MULTIPLIER)
        score -= reduction
        breakdown["whitelist_adjustment"] = -reduction
        reasons.append(
            f"Whitelisted by AbuseIPDB as known-good (score reduced by {(1 - WHITELIST_MULTIPLIER):.0%})"
        )

    score = round(max(0.0, min(100.0, score)), 1)
    breakdown = {k: round(v, 2) for k, v in breakdown.items()}
    return RiskAssessment(score=score, tier=tier_for_score(score), reasons=reasons, breakdown=breakdown)
