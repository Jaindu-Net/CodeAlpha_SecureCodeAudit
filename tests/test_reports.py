"""Tests for SARIF 2.1.0 schema compliance, HTML XSS escaping, MD/JSON/Guide exports."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import validate

from scaudit.enrich.enricher import enrich_findings
from scaudit.normalize.schema import (
    CodeLocation,
    Confidence,
    FileEntry,
    Finding,
    ScanResult,
    ScoreBreakdown,
    Severity,
    TargetType,
    ToolRunRecord,
    ToolStatus,
)
from scaudit.reports import (
    render_coding_guide,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)

_SARIF_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "sarif-schema-2.1.0.json"


def _sample_scan_with_xss_payload() -> ScanResult:
    findings = enrich_findings(
        [
            Finding(
                id="fnd_xss_1",
                fingerprint="fp_xss_1",
                title='XSS <script>alert("xss")</script>',
                vuln_family="xss",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                consensus_count=2,
                detected_by=["semgrep", "ast_python"],
                source_rule_ids=["scaudit.python.ssti-or-xss"],
                location=CodeLocation(
                    rel_path='views/<img src=x onerror=alert(1)>.py',
                    start_line=14,
                    end_line=14,
                    snippet_masked='14: return f"<script>alert(1)</script>"',
                ),
                cwe_id="CWE-79",
                description='Payload <script>alert("boom")</script>',
            )
        ]
    )
    return ScanResult(
        scan_id="scn_rep01",
        project_name='<script>alert("proj")</script>',
        target_type=TargetType.FILE,
        target_display="vuln.py",
        score_breakdown=ScoreBreakdown(score=74.0, grade="C", kloc=0.2),
        total_files=1,
        total_loc=20,
        languages={"Python": 1},
        files=[FileEntry(rel_path="views/app.py", language="Python", loc=20, size_bytes=400, risk_score=32.0, finding_count=1)],
        tool_runs=[ToolRunRecord(tool_name="ast_python", status=ToolStatus.SUCCESS, finding_count=1)],
        findings=findings,
    )


def test_sarif_validates_against_official_oasis_schema() -> None:
    scan = _sample_scan_with_xss_payload()
    sarif_str = render_sarif_report(scan)
    sarif_obj = json.loads(sarif_str)
    schema = json.loads(_SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    validate(instance=sarif_obj, schema=schema)
    assert sarif_obj["version"] == "2.1.0"
    assert sarif_obj["runs"][0]["results"][0]["ruleIndex"] == 0


def test_html_report_and_coding_guide_escape_xss() -> None:
    scan = _sample_scan_with_xss_payload()
    html_out = render_html_report(scan)
    assert "<script>alert" not in html_out
    assert "<img src=x onerror" not in html_out
    assert "&lt;script&gt;alert" in html_out

    guide_html = render_coding_guide(scan, fmt="html")
    assert "<script>alert" not in guide_html

    guide_md = render_coding_guide(scan, fmt="md")
    assert "CWE-79" in guide_md
    assert guide_md.endswith("\n") and not guide_md.endswith("\n\n")
    assert "**Recommended Controls:**\n\n- " in guide_md

    md_out = render_markdown_report(scan)
    assert "scn_rep01" in md_out
    assert md_out.endswith("\n") and not md_out.endswith("\n\n")
    assert "**How to fix:**\n\n- " in md_out

    json_out = render_json_report(scan)
    assert json.loads(json_out)["scan_id"] == "scn_rep01"
