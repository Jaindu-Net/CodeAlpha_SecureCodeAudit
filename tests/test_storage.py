"""Integration tests for SQLite migrations, repository CRUD, redaction, and scan diffing."""

from __future__ import annotations

from pathlib import Path

from scaudit.normalize.schema import (
    CodeLocation,
    Confidence,
    FileEntry,
    Finding,
    FindingEnrichment,
    ScanResult,
    ScoreBreakdown,
    Severity,
    SkippedFile,
    TaintHop,
    TargetType,
    ToolRunRecord,
    ToolStatus,
    TriageStatus,
)
from scaudit.storage.db import Database
from scaudit.storage.repository import ScanRepository


def _build_sample_scan(scan_id: str = "scn_test001", score: float = 65.0, grade: str = "C") -> ScanResult:
    raw_secret = "ghp_" + "SecretLeakForStorageTest1234567890"
    f1 = Finding(
        id=f"{scan_id}_f1",
        fingerprint="fp_sqli_app_12",
        title="SQL Injection via formatted query",
        vuln_family="sql-injection",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        consensus_count=2,
        detected_by=["bandit", "semgrep"],
        source_rule_ids=["B608", "python.lang.security.audit.formatted-sql-query"],
        location=CodeLocation(
            rel_path="app/db.py",
            start_line=12,
            end_line=12,
            snippet_masked=f'cursor.execute(f"SELECT * FROM users WHERE id = {{uid}}") # {raw_secret}',
        ),
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        owasp_category="A05:2025",
        owasp_2021_alias="A03:2021",
        cvss_version="3.1",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cvss_justification="Network-exploitable injection allowing full DB read/write.",
        description="User input reaches SQL execute unparameterized.",
        taint_trace=[
            TaintHop(line=10, symbol="uid", excerpt="uid = request.args['id']", role="source"),
            TaintHop(line=12, symbol="cursor.execute", excerpt="cursor.execute(...)", role="sink"),
        ],
        enrichment=FindingEnrichment(
            why_dangerous="Attackers can alter SQL logic.",
            remediation_steps=["Use parameterized placeholders."],
            insecure_example="cursor.execute(f'SELECT * FROM t WHERE id={x}')",
            secure_example="cursor.execute('SELECT * FROM t WHERE id = ?', (x,))",
        ),
    )
    f2 = Finding(
        id=f"{scan_id}_f2",
        fingerprint="fp_weak_hash_app_25",
        title="Weak MD5 hash",
        vuln_family="weak-crypto",
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        consensus_count=1,
        detected_by=["bandit"],
        source_rule_ids=["B324"],
        location=CodeLocation(rel_path="app/auth.py", start_line=25, end_line=25, snippet_masked="hashlib.md5(pw)"),
        cwe_id="CWE-328",
        owasp_category="A04:2025",
    )
    return ScanResult(
        scan_id=scan_id,
        project_name="demo-app",
        target_type=TargetType.FOLDER,
        target_display="D:/projects/demo-app",
        duration_ms=420,
        offline_mode=True,
        score_breakdown=ScoreBreakdown(
            score=score,
            grade=grade,
            kloc=1.2,
            active_weighted_points=9.0,
            penalty=35.0,
            caps_applied=["high_finding_cap:C"],
            severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0},
        ),
        total_files=2,
        total_loc=120,
        languages={"Python": 2},
        files=[
            FileEntry(rel_path="app/db.py", language="Python", loc=70, size_bytes=1800, risk_score=32.0, finding_count=1),
            FileEntry(rel_path="app/auth.py", language="Python", loc=50, size_bytes=1100, risk_score=4.0, finding_count=1),
        ],
        skipped_files=[SkippedFile(rel_path="logo.png", reason="binary_file")],
        tool_runs=[
            ToolRunRecord(tool_name="bandit", status=ToolStatus.SUCCESS, tool_version="1.7.9", duration_ms=200, finding_count=2),
            ToolRunRecord(tool_name="deps", status=ToolStatus.SKIPPED, error_message="Offline mode"),
        ],
        findings=[f1, f2],
    )


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    db = Database(tmp_path / "idem.db")
    db.initialize()
    db._initialized = False  # Force second run check
    db.initialize()

    with db.connect() as conn:
        rows = conn.execute("SELECT version, name FROM schema_migrations").fetchall()
    assert len(rows) == 1
    assert rows[0]["version"] == 1


def test_save_load_redact_and_query_scan(temp_repo: ScanRepository) -> None:
    scan = _build_sample_scan()
    temp_repo.save_scan(scan)

    loaded = temp_repo.get_scan("scn_test001")
    assert loaded is not None
    assert loaded.project_name == "demo-app"
    assert loaded.score_breakdown.grade == "C"
    assert len(loaded.findings) == 2
    assert len(loaded.files) == 2
    assert len(loaded.tool_runs) == 2
    assert loaded.skipped_files[0].reason == "binary_file"

    # Secret inside snippet MUST have been masked before DB write.
    sqli = loaded.findings[0]
    assert "SecretLeakForStorageTest" not in sqli.location.snippet_masked
    assert "ghp_***90" in sqli.location.snippet_masked

    # Filtering tests
    high_only = temp_repo.query_findings("scn_test001", severity="high")
    assert [f.id for f in high_only] == ["scn_test001_f1"]

    by_tool = temp_repo.query_findings("scn_test001", tool="semgrep")
    assert [f.id for f in by_tool] == ["scn_test001_f1"]

    by_search = temp_repo.query_findings("scn_test001", search="MD5")
    assert [f.id for f in by_search] == ["scn_test001_f2"]


def test_triage_bulk_and_delete_cascade(temp_repo: ScanRepository) -> None:
    temp_repo.save_scan(_build_sample_scan("scn_t1"))

    updated = temp_repo.bulk_triage(
        ["scn_t1_f1", "scn_t1_f2"],
        TriageStatus.FALSE_POSITIVE,
        comment="Checked manually with token " + "ghp_" + "ShouldMaskInComment1234567890",
    )
    assert updated == 2

    found = temp_repo.get_finding("scn_t1_f1")
    assert found is not None
    _, finding = found
    assert finding.triage_status == TriageStatus.FALSE_POSITIVE
    assert "ShouldMaskInComment" not in finding.triage_comment

    scans = temp_repo.list_scans()
    assert len(scans) == 1
    assert scans[0]["total_findings"] == 2

    assert temp_repo.delete_scan("scn_t1") is True
    assert temp_repo.get_scan("scn_t1") is None
    assert temp_repo.get_finding("scn_t1_f1") is None


def test_compare_scans_diff(temp_repo: ScanRepository) -> None:
    scan_a = _build_sample_scan("scn_a", score=65.0, grade="C")
    scan_b = _build_sample_scan("scn_b", score=92.0, grade="A")
    # Remove SQLi (fixed) and add one new medium finding in scan_b.
    scan_b.findings = [
        scan_b.findings[1],
        Finding(
            id="scn_b_f3",
            fingerprint="fp_debug_app_5",
            title="Flask debug mode enabled",
            vuln_family="debug-enabled",
            severity=Severity.MEDIUM,
            detected_by=["semgrep"],
            location=CodeLocation(rel_path="app/run.py", start_line=5, end_line=5),
        ),
    ]
    temp_repo.save_scan(scan_a)
    temp_repo.save_scan(scan_b)

    diff = temp_repo.compare_scans("scn_a", "scn_b")
    assert diff is not None
    assert diff.score_delta == 27.0
    assert diff.grade_a == "C"
    assert diff.grade_b == "A"
    assert [f.fingerprint for f in diff.fixed_findings] == ["fp_sqli_app_12"]
    assert [f.fingerprint for f in diff.new_findings] == ["fp_debug_app_5"]
    assert [f.fingerprint for f in diff.unchanged_findings] == ["fp_weak_hash_app_25"]


def test_osv_cache_roundtrip_and_expiry(temp_repo: ScanRepository) -> None:
    temp_repo.set_osv_cache("PyPI:requests:2.31.0", {"vulns": [{"id": "GHSA-test"}]})
    hit = temp_repo.get_osv_cache("PyPI:requests:2.31.0", max_age_seconds=3600)
    assert hit == {"vulns": [{"id": "GHSA-test"}]}
    expired = temp_repo.get_osv_cache("PyPI:requests:2.31.0", max_age_seconds=-1)
    assert expired is None
