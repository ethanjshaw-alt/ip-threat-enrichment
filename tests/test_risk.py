"""Unit tests for the risk-scoring function (app/risk.py)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.config import RISK_WEIGHTS
from app.risk import compute_risk, recency_factor, tier_for_score

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def days_ago(days: float) -> datetime:
    return NOW - timedelta(days=days)


def test_weights_add_up_to_100() -> None:
    assert sum(RISK_WEIGHTS.values()) == 100


def test_clean_ip_scores_zero() -> None:
    risk = compute_risk(0, 0, 0, None, False, False, now=NOW)
    assert risk.score == 0
    assert risk.tier == "Low"
    assert "No abuse reports" in risk.reasons


def test_all_missing_values_treated_as_zero() -> None:
    risk = compute_risk(None, None, None, None, None, None, now=NOW)
    assert risk.score == 0
    assert risk.tier == "Low"


def test_worst_case_scores_100() -> None:
    risk = compute_risk(100, 5000, 900, days_ago(0.1), True, False, now=NOW)
    assert risk.score == 100
    assert risk.tier == "Critical"


def test_abuse_confidence_is_proportional() -> None:
    risk = compute_risk(50, 0, 0, None, False, now=NOW)
    assert risk.breakdown["abuse_confidence"] == 25  # half of the 50-point weight
    assert any("confidence score 50/100" in r for r in risk.reasons)


def test_report_volume_is_log_scaled_and_capped() -> None:
    ten = compute_risk(0, 10, 0, None, False, now=NOW).breakdown["report_volume"]
    hundred = compute_risk(0, 100, 0, None, False, now=NOW).breakdown["report_volume"]
    ten_thousand = compute_risk(0, 10_000, 0, None, False, now=NOW).breakdown["report_volume"]
    assert 0 < ten < hundred
    assert hundred == ten_thousand == RISK_WEIGHTS["report_volume"]
    # log scale: 10 reports already earns about half the points
    assert ten > RISK_WEIGHTS["report_volume"] * 0.45


def test_distinct_reporters_reason_and_cap() -> None:
    risk = compute_risk(0, 100, 45, None, False, now=NOW)
    assert "Reported by 45 distinct users" in " ".join(risk.reasons)
    assert risk.breakdown["distinct_reporters"] == pytest.approx(15 * 45 / 50, abs=0.01)
    assert compute_risk(0, 100, 500, None, False, now=NOW).breakdown["distinct_reporters"] == 15


def test_singular_wording() -> None:
    reasons = " ".join(compute_risk(10, 1, 1, days_ago(1.5), False, now=NOW).reasons)
    assert "1 abuse report " in reasons
    assert "1 distinct user " in reasons
    assert "Last reported 1 day ago" in reasons


@pytest.mark.parametrize(
    ("age", "expected"),
    [(0, 1.0), (1, 1.0), (45.5, 0.5), (90, 0.0), (400, 0.0)],
)
def test_recency_factor_decays_linearly(age: float, expected: float) -> None:
    factor, _ = recency_factor(days_ago(age), NOW)
    assert factor == pytest.approx(expected, abs=0.01)


def test_recency_reason_text() -> None:
    assert "Last reported 2 days ago" in " ".join(compute_risk(10, 5, 2, days_ago(2.2), False, now=NOW).reasons)
    assert "less than a day ago" in " ".join(compute_risk(10, 5, 2, days_ago(0.2), False, now=NOW).reasons)


def test_naive_datetime_treated_as_utc() -> None:
    naive = days_ago(2).replace(tzinfo=None)
    assert compute_risk(10, 5, 2, naive, False, now=NOW).breakdown["recency"] > 0


def test_tor_adds_flat_bonus_and_reason() -> None:
    without = compute_risk(20, 5, 2, None, False, now=NOW)
    with_tor = compute_risk(20, 5, 2, None, True, now=NOW)
    assert with_tor.score - without.score == pytest.approx(RISK_WEIGHTS["tor"], abs=0.1)
    assert any(r.startswith("Tor exit node") for r in with_tor.reasons)


def test_whitelist_reduces_score() -> None:
    normal = compute_risk(80, 100, 50, days_ago(1), False, False, now=NOW)
    whitelisted = compute_risk(80, 100, 50, days_ago(1), False, True, now=NOW)
    assert whitelisted.score == pytest.approx(normal.score * 0.25, abs=0.1)
    assert any("Whitelisted" in r for r in whitelisted.reasons)


@pytest.mark.parametrize(
    ("score", "tier"),
    [(0, "Low"), (24.9, "Low"), (25, "Medium"), (49.9, "Medium"), (50, "High"), (74.9, "High"), (75, "Critical"), (100, "Critical")],
)
def test_tier_boundaries(score: float, tier: str) -> None:
    assert tier_for_score(score) == tier


def test_realistic_brute_forcer_is_high() -> None:
    risk = compute_risk(78, 64, 27, days_ago(2), False, now=NOW)
    assert risk.tier == "High"
    assert 0 <= risk.score <= 100
    assert len(risk.reasons) == 4


def test_out_of_range_input_is_clamped() -> None:
    assert compute_risk(250, -5, -1, None, False, now=NOW).breakdown["abuse_confidence"] == 50
