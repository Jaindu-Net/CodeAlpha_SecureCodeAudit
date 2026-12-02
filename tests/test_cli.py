"""CLI tests verifying exit codes (0/1/2), offline scans, DB sharing, and doctor."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from scaudit.cli.app import app
from scaudit.storage import Database, ScanRepository

runner = CliRunner()


def test_cli_scan_exit_codes_and_shared_db(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_shared.db"
    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text("import pickle\ndef f(x):\n    return pickle.loads(x)\n", encoding="utf-8")

    clean_file = tmp_path / "clean.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    # 1. Clean scan -> exit code 0 even with --fail-on low
    res_clean = runner.invoke(
        app,
        ["scan", str(clean_file), "--tools", "ast_python", "--offline", "--fail-on", "low", "--db", str(db_file)],
    )
    assert res_clean.exit_code == 0

    # 2. Vulnerable scan -> exit code 1 with --fail-on high
    res_vuln = runner.invoke(
        app,
        [
            "scan",
            str(vuln_file),
            "--tools",
            "ast_python",
            "--offline",
            "--fail-on",
            "high",
            "--format",
            "json",
            "--db",
            str(db_file),
        ],
    )
    assert res_vuln.exit_code == 1
    payload = json.loads(res_vuln.stdout)
    scan_id = payload["scan_id"]

    # 3. Verify same scan is readable from shared SQLite DB (dashboard datastore)
    repo = ScanRepository(Database(db_file))
    stored = repo.get_scan(scan_id)
    assert stored is not None
    assert len(stored.findings) >= 1

    # 4. Bad path -> exit code 2
    res_err = runner.invoke(app, ["scan", str(tmp_path / "missing_dir"), "--db", str(db_file)])
    assert res_err.exit_code == 2

    # 5. Report export & triage CLI
    out_sarif = tmp_path / "out.sarif"
    res_rep = runner.invoke(app, ["report", scan_id, "--format", "sarif", "-o", str(out_sarif), "--db", str(db_file)])
    assert res_rep.exit_code == 0
    assert json.loads(out_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"

    fid = stored.findings[0].id
    res_triage = runner.invoke(app, ["triage", fid, "--status", "fp", "--comment", "Reviewed", "--db", str(db_file)])
    assert res_triage.exit_code == 0


def test_dashboard_refuses_remote_bind_without_flag() -> None:
    res = runner.invoke(app, ["dashboard", "--host", "0.0.0.0"])
    assert res.exit_code == 2
    assert "--allow-remote" in res.stdout
