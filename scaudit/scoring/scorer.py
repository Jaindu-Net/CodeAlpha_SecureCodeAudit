"""Transparent security scoring and A-F project grading formula."""

from __future__ import annotations

import math

from scaudit.normalize.schema import (
    Confidence,
    FileEntry,
    Finding,
    ScoreBreakdown,
    Severity,
    TriageStatus,
)

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 15.0,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}

CONFIDENCE_MULTIPLIER: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.75,
    Confidence.LOW: 0.5,
}

_EXCLUDED_TRIAGE = {TriageStatus.FALSE_POSITIVE, TriageStatus.ACCEPTED_RISK}


def grade_from_score(score: float) -> str:
    """Map numeric 0-100 security score to letter grade A-F."""
    if score >= 90.0:
        return "A"
    if score >= 75.0:
        return "B"
    if score >= 60.0:
        return "C"
    if score >= 40.0:
        return "D"
    return "F"


def score_scan(
    findings: list[Finding],
    files: list[FileEntry],
    total_loc: int,
) -> tuple[ScoreBreakdown, list[FileEntry]]:
    """Compute per-file risk scores and overall transparent A-F project security grade.

    Formula:
      1. Filter out findings triaged as `false_positive` or `accepted_risk`.
      2. Weight each active finding: `SEVERITY_WEIGHT * CONFIDENCE_MULTIPLIER`.
      3. Per-file risk score (0-100): `min(100, round(file_points * 4.0, 1))`.
      4. Project penalty uses LOC-normalized density (`kloc = max(0.2, total_loc / 1000)`):
         `penalty = 100 * (1 - exp(-(total_points / kloc) / 40))`.
      5. Hard grade caps: >=1 active Critical caps score at 59.0 (Grade D);
         >=1 active High (with no Critical) caps score at 74.0 (Grade C).
    """
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    file_points: dict[str, float] = {}
    file_counts: dict[str, int] = {}
    total_points = 0.0

    for f in findings:
        if f.triage_status in _EXCLUDED_TRIAGE:
            continue
        severity_counts[f.severity.value] += 1
        pts = SEVERITY_WEIGHTS[f.severity] * CONFIDENCE_MULTIPLIER[f.confidence]
        total_points += pts
        rel = f.location.rel_path
        file_points[rel] = file_points.get(rel, 0.0) + pts
        file_counts[rel] = file_counts.get(rel, 0) + 1

    updated_files: list[FileEntry] = []
    for fe in files:
        pts = file_points.get(fe.rel_path, 0.0)
        updated_files.append(
            fe.model_copy(
                update={
                    "risk_score": min(100.0, round(pts * 4.0, 1)),
                    "finding_count": file_counts.get(fe.rel_path, 0),
                }
            )
        )
    updated_files.sort(key=lambda fe: (-fe.risk_score, -fe.finding_count, fe.rel_path))

    kloc = round(max(0.2, total_loc / 1000.0), 3)
    density = total_points / kloc
    penalty = round(100.0 * (1.0 - math.exp(-density / 40.0)), 2)
    raw_score = max(0.0, round(100.0 - penalty, 1))

    caps_applied: list[str] = []
    if severity_counts["critical"] > 0 and raw_score > 59.0:
        raw_score = 59.0
        caps_applied.append("active_critical_cap:D (max 59.0)")
    elif severity_counts["high"] > 0 and raw_score > 74.0:
        raw_score = 74.0
        caps_applied.append("active_high_cap:C (max 74.0)")

    breakdown = ScoreBreakdown(
        score=raw_score,
        grade=grade_from_score(raw_score),
        kloc=kloc,
        active_weighted_points=round(total_points, 2),
        penalty=penalty,
        caps_applied=caps_applied,
        severity_counts=severity_counts,
    )
    return breakdown, updated_files
