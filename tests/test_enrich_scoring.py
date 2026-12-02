"""Tests for OWASP Top 10:2025, CWE Top 25, CVSS math, enrichment KB, and A-F scoring."""

from __future__ import annotations

from scaudit.enrich.cvss import calculate_cvss31_base
from scaudit.enrich.cwe_top25 import lookup_cwe
from scaudit.enrich.enricher import enrich_finding
from scaudit.enrich.owasp_2025 import OWASP_2025_CATEGORIES, resolve_owasp
from scaudit.normalize.schema import CodeLocation, Confidence, FileEntry, Finding, Severity, TriageStatus
from scaudit.scoring.scorer import score_scan


def test_owasp_2025_and_cwe_mappings() -> None:
    assert len(OWASP_2025_CATEGORIES) == 10
    owasp_ssrf, alias_2021 = resolve_owasp("CWE-918", "ssrf")
    assert owasp_ssrf.startswith("A01:2025")
    assert alias_2021 == "A10:2021"

    owasp_sqli, _ = resolve_owasp("CWE-89", "sql-injection")
    assert owasp_sqli.startswith("A05:2025")

    cwe_info = lookup_cwe("CWE-79")
    assert cwe_info is not None
    assert cwe_info.top25_2025_rank == 1


def test_cvss31_reference_vectors() -> None:
    # Classic max critical vector = 10.0, standard RCE AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8
    assert calculate_cvss31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert calculate_cvss31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0


def test_enrich_finding_populates_kb_and_cvss() -> None:
    raw_f = Finding(
        title="SQLi",
        vuln_family="sql-injection",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=CodeLocation(rel_path="app.py", start_line=10, end_line=10),
        cwe_id="CWE-89",
    )
    enriched = enrich_finding(raw_f)
    assert enriched.owasp_category.startswith("A05:2025")
    assert enriched.cvss_version == "3.1"
    assert enriched.cvss_score > 7.0
    assert enriched.enrichment.why_dangerous
    assert enriched.enrichment.insecure_example
    assert enriched.enrichment.secure_example


def test_scoring_formula_caps_and_triage_exclusion() -> None:
    files = [FileEntry(rel_path="app.py", language="Python", loc=1000, size_bytes=20000)]
    crit = Finding(
        title="RCE",
        vuln_family="command-injection",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        location=CodeLocation(rel_path="app.py", start_line=5, end_line=5),
    )

    breakdown, scored_files = score_scan([crit], files, total_loc=1000)
    assert breakdown.score <= 59.0
    assert breakdown.grade in {"D", "F"}
    assert scored_files[0].finding_count == 1
    assert scored_files[0].risk_score > 0

    # Marking Critical as False Positive restores A grade cleanly.
    fp_crit = crit.model_copy(update={"triage_status": TriageStatus.FALSE_POSITIVE})
    clean_bd, clean_files = score_scan([fp_crit], files, total_loc=1000)
    assert clean_bd.score == 100.0
    assert clean_bd.grade == "A"
    assert clean_files[0].risk_score == 0.0
