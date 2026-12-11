"""Weighted cluster posture scoring by severity and category."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from eks_pulse.checks import Result

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 4.0,
    "HIGH": 3.0,
    "MEDIUM": 2.0,
    "LOW": 1.0,
}

STATUS_CREDIT: dict[str, float] = {
    "PASS": 1.0,
    "WARN": 0.5,
    "FAIL": 0.0,
}

CATEGORY_ORDER: tuple[str, ...] = ("security", "finops")


@dataclass(frozen=True)
class CategoryScore:
    """Weighted score and check counts for a single category."""

    category: str
    score: float
    total: int
    passed: int
    warned: int
    failed: int
    earned_weight: float
    max_weight: float


@dataclass(frozen=True)
class ScoreSummary:
    """Overall weighted posture score and per-category breakdown."""

    overall_score: float
    total: int
    passed: int
    warned: int
    failed: int
    earned_weight: float
    max_weight: float
    categories: dict[str, CategoryScore]


def _result_category(result: Result) -> str:
    if result.category:
        return result.category
    return "finops" if result.check_id.startswith("FIN-") else "security"


def _compute_pct(earned: float, maximum: float) -> float:
    if maximum <= 0.0:
        return 100.0
    raw = (earned / maximum) * 100.0
    clamped = max(0.0, min(100.0, raw))
    return round(clamped, 1)


def compute_score(results: Iterable[Result]) -> ScoreSummary:
    """Compute overall weighted score percentage and per-category totals.

    Each check is weighted by severity (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1).
    PASS earns full weight, WARN earns half weight, and FAIL earns zero weight.
    An empty or all-PASS result set scores 100.0.
    """
    grouped: dict[str, list[Result]] = {}
    all_results = list(results)
    for item in all_results:
        cat = _result_category(item)
        grouped.setdefault(cat, []).append(item)

    ordered_keys = [cat for cat in CATEGORY_ORDER if cat in grouped] + sorted(
        cat for cat in grouped if cat not in CATEGORY_ORDER
    )

    categories: dict[str, CategoryScore] = {}
    total_earned = 0.0
    total_max = 0.0
    total_passed = 0
    total_warned = 0
    total_failed = 0

    for cat in ordered_keys:
        cat_results = grouped[cat]
        cat_earned = 0.0
        cat_max = 0.0
        passed = 0
        warned = 0
        failed = 0

        for res in cat_results:
            weight = SEVERITY_WEIGHTS.get(res.severity, 1.0)
            credit = STATUS_CREDIT.get(res.status, 0.0)
            cat_max += weight
            cat_earned += weight * credit

            if res.status == "PASS":
                passed += 1
            elif res.status == "WARN":
                warned += 1
            else:
                failed += 1

        categories[cat] = CategoryScore(
            category=cat,
            score=_compute_pct(cat_earned, cat_max),
            total=len(cat_results),
            passed=passed,
            warned=warned,
            failed=failed,
            earned_weight=round(cat_earned, 2),
            max_weight=round(cat_max, 2),
        )

        total_earned += cat_earned
        total_max += cat_max
        total_passed += passed
        total_warned += warned
        total_failed += failed

    return ScoreSummary(
        overall_score=_compute_pct(total_earned, total_max),
        total=len(all_results),
        passed=total_passed,
        warned=total_warned,
        failed=total_failed,
        earned_weight=round(total_earned, 2),
        max_weight=round(total_max, 2),
        categories=categories,
    )
