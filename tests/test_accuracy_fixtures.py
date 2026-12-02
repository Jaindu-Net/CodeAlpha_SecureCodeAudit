"""Fixture-based accuracy tests checking recall against ground_truth.json and clean control."""

from __future__ import annotations

import json
from pathlib import Path

from scaudit.analyzers import BanditAdapter, PythonAstAdapter, SecretsAdapter, SemgrepAdapter
from scaudit.core.ingest import ingest_local_path
from scaudit.core.pipeline import ScanOptions, run_scan_pipeline
from scaudit.normalize.schema import Severity, ToolStatus

_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_fixtures_detect_ground_truth_vulnerabilities(tmp_path: Path) -> None:
    ground_truth = json.loads((_FIXTURES_DIR / "ground_truth.json").read_text(encoding="utf-8"))

    # Run all offline static code analyzers (include Semgrep when OS allows socketpair).
    adapters = [BanditAdapter(), SecretsAdapter(), PythonAstAdapter(), SemgrepAdapter()]
    with ingest_local_path(_FIXTURES_DIR, sandbox_root=tmp_path / "sbx") as ingested:
        scan = run_scan_pipeline(
            ingested,
            options=ScanOptions(offline=True),
            adapters=adapters,
        )

    semgrep_run = next((tr for tr in scan.tool_runs if tr.tool_name == "semgrep"), None)
    semgrep_available = semgrep_run is not None and semgrep_run.status == ToolStatus.SUCCESS

    by_file: dict[str, set[tuple[str, str]]] = {}
    for f in scan.findings:
        by_file.setdefault(f.location.rel_path, set()).add((f.vuln_family, f.cwe_id))

    # Python fixture must be detected by Bandit + AST + Secrets regardless of Semgrep sandbox state.
    py_hits = by_file.get("vuln_python.py", set())
    for expected in ground_truth["vuln_python.py"]:
        assert (expected["vuln_family"], expected["cwe_id"]) in py_hits, f"Missing Python hit: {expected}"

    # Verify consensus elevation occurred on Python findings corroborated by Bandit + AST.
    assert any(
        f.location.rel_path == "vuln_python.py" and f.consensus_count >= 2
        for f in scan.findings
    )

    # Clean Python fixture should produce zero high/critical findings.
    clean_high_crit = [
        f
        for f in scan.findings
        if f.location.rel_path == "clean_python.py" and f.severity in {Severity.HIGH, Severity.CRITICAL}
    ]
    assert clean_high_crit == []

    # JS fixture checks secret detection unconditionally, plus Semgrep rules when Semgrep runs.
    js_hits = by_file.get("vuln_js.js", set())
    assert ("hardcoded-secret", "CWE-798") in js_hits
    if semgrep_available:
        for expected in ground_truth["vuln_js.js"]:
            assert (expected["vuln_family"], expected["cwe_id"]) in js_hits, f"Missing JS hit: {expected}"
