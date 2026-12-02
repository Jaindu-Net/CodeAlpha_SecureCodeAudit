"""Unit and integration tests for static analyzer adapters."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import httpx

from scaudit.analyzers.ast_python import PythonAstAdapter
from scaudit.analyzers.bandit_adapter import BanditAdapter
from scaudit.analyzers.base import SubprocessOutcome
from scaudit.analyzers.deps_adapter import DepsAdapter
from scaudit.analyzers.secrets_adapter import SecretsAdapter
from scaudit.analyzers.semgrep_adapter import SemgrepAdapter
from scaudit.core.inventory import build_inventory
from scaudit.normalize.schema import Severity, ToolStatus
from scaudit.storage.repository import ScanRepository


def test_bandit_ignores_malicious_target_ini(tmp_path: Path) -> None:
    # Target includes a .bandit file trying to skip B608/B301 — BanditAdapter must override it.
    (tmp_path / ".bandit").write_text("[bandit]\nskips = B101,B301,B608\n", encoding="utf-8")
    (tmp_path / "vuln.py").write_text(
        "import pickle\n"
        "def bad(cur, uid, data):\n"
        "    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n"
        "    return pickle.loads(data)\n",
        encoding="utf-8",
    )
    inv = build_inventory(tmp_path)
    res = BanditAdapter().run(tmp_path, inv, timeout_s=30, offline=True)
    assert res.status == ToolStatus.SUCCESS
    rule_ids = {f.rule_id for f in res.findings}
    assert "B608" in rule_ids
    assert "B301" in rule_ids


def test_python_ast_builds_source_to_sink_trace(tmp_path: Path) -> None:
    (tmp_path / "routes.py").write_text(
        "from flask import request\n"
        "import subprocess\n\n"
        "def run_ping():\n"
        "    host = request.args.get('host')\n"
        "    cmd = f'ping -c 1 {host}'\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    inv = build_inventory(tmp_path)
    res = PythonAstAdapter().run(tmp_path, inv, timeout_s=15, offline=True)
    assert res.status == ToolStatus.SUCCESS
    cmd_findings = [f for f in res.findings if f.vuln_family == "command-injection"]
    assert len(cmd_findings) == 1
    trace = cmd_findings[0].taint_trace
    assert len(trace) >= 2
    assert trace[0].role == "source"
    assert trace[-1].role == "sink"


def test_secrets_adapter_masks_all_detected_values(tmp_path: Path) -> None:
    raw_gh = "ghp_" + "UnitTestSecretValue1234567890ABCDEF"
    raw_aws = "AKIA" + "IOSFODNN7UNITTEST"
    (tmp_path / "cfg.py").write_text(
        f'TOKEN = "{raw_gh}"\nAWS_ID = "{raw_aws}"\nSAFE = "changeme"\n',
        encoding="utf-8",
    )
    inv = build_inventory(tmp_path)
    res = SecretsAdapter().run(tmp_path, inv, timeout_s=15, offline=True)
    assert res.status == ToolStatus.SUCCESS
    assert len(res.findings) >= 2
    for f in res.findings:
        assert "UnitTestSecretValue" not in f.snippet_masked
        assert "IOSFODNN7UNITTEST" not in f.snippet_masked


def test_deps_adapter_offline_skip_and_mocked_osv(tmp_path: Path, temp_repo: ScanRepository) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\nflask>=2.0\n", encoding="utf-8")
    inv = build_inventory(tmp_path)

    offline_res = DepsAdapter().run(tmp_path, inv, timeout_s=15, offline=True, repo=temp_repo)
    assert offline_res.status == ToolStatus.SKIPPED
    assert "offline" in offline_res.error_message.lower()

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]})
        if request.url.path == "/v1/vulns/GHSA-test-1234":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-test-1234",
                    "aliases": ["CVE-2023-32681"],
                    "summary": "Unintended leak of Proxy-Authorization header",
                    "database_specific": {"severity": "MEDIUM", "cwe_ids": ["CWE-200"]},
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}],
                    "affected": [{"package": {"name": "requests"}, "ranges": [{"events": [{"fixed": "2.31.0"}]}]}],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_mock_handler)
    real_client = httpx.Client

    with patch("scaudit.analyzers.deps_adapter.httpx.Client", side_effect=lambda **kw: real_client(transport=transport)):
        online_res = DepsAdapter().run(tmp_path, inv, timeout_s=15, offline=False, repo=temp_repo)

    assert online_res.status == ToolStatus.SUCCESS
    cves = {f.advisory_id for f in online_res.findings if f.advisory_id}
    assert "CVE-2023-32681" in cves
    unpinned = [f for f in online_res.findings if f.vuln_family == "unpinned-dependency"]
    assert len(unpinned) == 1
    assert unpinned[0].severity == Severity.INFO


def test_semgrep_adapter_parses_mocked_output_and_handles_timeout(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("eval(userInput);\n", encoding="utf-8")
    inv = build_inventory(tmp_path)

    mock_json = (
        '{"results": [{"check_id": "scaudit.js.eval-injection", "path": "app.js", '
        '"start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 15}, '
        '"extra": {"severity": "ERROR", "message": "Dynamic eval", "lines": "eval(userInput);", '
        '"metadata": {"cwe": "CWE-95", "owasp": "A05:2025", "vuln_family": "code-injection"}}}]}'
    )
    adapter = SemgrepAdapter()
    with patch("scaudit.analyzers.semgrep_adapter._resolve_semgrep_binary", return_value=("semgrep", "semgrep")), \
         patch("scaudit.analyzers.semgrep_adapter.run_tool_subprocess", return_value=SubprocessOutcome(0, mock_json, "", False)):
        res = adapter.run(tmp_path, inv, timeout_s=20, offline=True)
    assert res.status == ToolStatus.SUCCESS
    assert len(res.findings) == 1
    assert res.findings[0].cwe_id == "CWE-95"

    with patch("scaudit.analyzers.semgrep_adapter._resolve_semgrep_binary", return_value=("semgrep", "semgrep")), \
         patch("scaudit.analyzers.semgrep_adapter.run_tool_subprocess", return_value=SubprocessOutcome(-1, "", "Timed out", True)):
        timeout_res = adapter.run(tmp_path, inv, timeout_s=1, offline=True)
    assert timeout_res.status == ToolStatus.TIMEOUT
