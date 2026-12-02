"""Tests for cross-tool normalization, deduplication, and consensus confidence."""

from __future__ import annotations

from scaudit.analyzers.base import RawFinding
from scaudit.normalize.dedup import deduplicate_findings
from scaudit.normalize.mappers import map_raw_findings
from scaudit.normalize.schema import Confidence, Severity, TaintHop


def test_dedup_clusters_corroborating_tools_and_boosts_confidence() -> None:
    raw = [
        RawFinding(
            tool_name="bandit",
            rule_id="B608",
            title="SQL formatting",
            vuln_family="sql-injection",
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            rel_path="app/db.py",
            start_line=15,
            end_line=15,
            snippet_masked='cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
            cwe_id="CWE-89",
        ),
        RawFinding(
            tool_name="semgrep",
            rule_id="scaudit.python.sql-string-formatting",
            title="Formatted SQL",
            vuln_family="sql-injection",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            rel_path="app/db.py",
            start_line=16,
            end_line=16,
            snippet_masked='15: q = f"..."\n16: cursor.execute(q)',
            cwe_id="CWE-89",
        ),
        RawFinding(
            tool_name="ast_python",
            rule_id="ast.python.sql-injection",
            title="AST SQLi",
            vuln_family="sql-injection",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            rel_path="app/db.py",
            start_line=16,
            end_line=16,
            cwe_id="CWE-89",
            taint_trace=[TaintHop(line=14, symbol="uid", excerpt="uid = request.args['id']", role="source")],
        ),
    ]

    mapped = map_raw_findings(raw)
    merged = deduplicate_findings(mapped)
    assert len(merged) == 1
    finding = merged[0]
    assert finding.consensus_count == 3
    assert set(finding.detected_by) == {"bandit", "semgrep", "ast_python"}
    assert finding.confidence == Confidence.HIGH
    assert finding.severity == Severity.HIGH
    assert len(finding.taint_trace) == 1


def test_dedup_keeps_distinct_vulnerabilities_separate() -> None:
    raw = [
        RawFinding(
            tool_name="bandit",
            rule_id="B608",
            title="SQLi 1",
            vuln_family="sql-injection",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            rel_path="app/db.py",
            start_line=10,
            end_line=10,
            cwe_id="CWE-89",
        ),
        RawFinding(
            tool_name="bandit",
            rule_id="B608",
            title="SQLi 2",
            vuln_family="sql-injection",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            rel_path="app/db.py",
            start_line=45,
            end_line=45,
            cwe_id="CWE-89",
        ),
    ]
    merged = deduplicate_findings(map_raw_findings(raw))
    assert len(merged) == 2
