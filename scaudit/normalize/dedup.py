"""Cross-tool finding deduplication and consensus confidence calculation."""

from __future__ import annotations

from scaudit.normalize.schema import Confidence, Finding

_LINE_PROXIMITY_WINDOW = 3


def _same_cluster(existing: Finding, candidate: Finding) -> bool:
    """Determine if two canonical findings refer to the same underlying issue."""
    if existing.location.rel_path != candidate.location.rel_path:
        return False

    if existing.package_name or candidate.package_name:
        return (
            existing.package_name.lower() == candidate.package_name.lower()
            and existing.advisory_id == candidate.advisory_id
            and existing.vuln_family == candidate.vuln_family
        )

    # Match by shared vulnerability family or identical CWE within +/- 3 lines.
    same_family = existing.vuln_family == candidate.vuln_family
    same_cwe = bool(existing.cwe_id and existing.cwe_id == candidate.cwe_id)
    if not (same_family or same_cwe):
        return False

    return abs(existing.location.start_line - candidate.location.start_line) <= _LINE_PROXIMITY_WINDOW


def _merge_findings(base: Finding, other: Finding) -> Finding:
    """Merge a corroborating finding into base and elevate consensus confidence."""
    tools = list(dict.fromkeys([*base.detected_by, *other.detected_by]))
    rules = list(dict.fromkeys([*base.source_rule_ids, *other.source_rule_ids]))

    best_sev = base.severity if base.severity.rank >= other.severity.rank else other.severity
    consensus_count = len(tools)
    confidence = Confidence.HIGH if consensus_count >= 2 else (
        base.confidence if base.confidence == Confidence.HIGH else other.confidence
    )

    best_trace = base.taint_trace if len(base.taint_trace) >= len(other.taint_trace) else other.taint_trace
    best_snippet = (
        base.location.snippet_masked
        if len(base.location.snippet_masked) >= len(other.location.snippet_masked)
        else other.location.snippet_masked
    )
    best_cwe = base.cwe_id or other.cwe_id
    best_desc = base.description if len(base.description) >= len(other.description) else other.description

    return base.model_copy(
        update={
            "severity": best_sev,
            "confidence": confidence,
            "consensus_count": consensus_count,
            "detected_by": tools,
            "source_rule_ids": rules,
            "cwe_id": best_cwe,
            "description": best_desc,
            "taint_trace": best_trace,
            "location": base.location.model_copy(
                update={
                    "start_line": min(base.location.start_line, other.location.start_line),
                    "end_line": max(base.location.end_line, other.location.end_line),
                    "snippet_masked": best_snippet,
                }
            ),
        }
    )


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Cluster corroborating cross-tool findings and compute consensus confidence."""
    ordered = sorted(
        findings,
        key=lambda f: (
            f.location.rel_path,
            f.location.start_line,
            -f.severity.rank,
        ),
    )

    clusters: list[Finding] = []
    for candidate in ordered:
        merged_idx: int | None = None
        for idx, existing in enumerate(clusters):
            if _same_cluster(existing, candidate):
                merged_idx = idx
                break
        if merged_idx is not None:
            clusters[merged_idx] = _merge_findings(clusters[merged_idx], candidate)
        else:
            clusters.append(candidate)

    # Sort final results highest-risk first.
    clusters.sort(
        key=lambda f: (-f.severity.rank, -f.consensus_count, f.location.rel_path, f.location.start_line)
    )
    return clusters
