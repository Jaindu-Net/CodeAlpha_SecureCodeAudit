"""Tests for Tier 2 dry-run patch suggestions and explicit --apply mode."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from scaudit.cli.app import app
from scaudit.fixes.patcher import apply_patches, generate_patches_for_scan
from scaudit.normalize.schema import CodeLocation, Finding, ScanResult, Severity, TargetType
from scaudit.storage import Database, ScanRepository

runner = CliRunner()


def test_patch_generation_dry_run_and_apply(tmp_path: Path) -> None:
    target_file = tmp_path / "app.py"
    original = (
        "import yaml\n"
        "import requests\n"
        "cfg = yaml.load(raw)\n"
        "requests.get('https://example.com', verify=False)\n"
    )
    target_file.write_text(original, encoding="utf-8")

    scan = ScanResult(
        project_name="patch-demo",
        target_type=TargetType.FOLDER,
        target_display=str(tmp_path),
        findings=[
            Finding(
                id="f_yaml",
                title="Unsafe yaml.load",
                vuln_family="insecure-deserialization",
                severity=Severity.HIGH,
                location=CodeLocation(rel_path="app.py", start_line=3, end_line=3),
            ),
            Finding(
                id="f_tls",
                title="TLS verify=False",
                vuln_family="tls-verification-disabled",
                severity=Severity.HIGH,
                location=CodeLocation(rel_path="app.py", start_line=4, end_line=4),
            ),
        ],
    )

    patches = generate_patches_for_scan(scan, target_root=tmp_path)
    assert len(patches) == 2
    assert "yaml.safe_load(raw)" in patches[0].unified_diff
    assert "verify=True" in patches[1].unified_diff
    # Dry-run never modifies files
    assert target_file.read_text(encoding="utf-8") == original

    db_file = tmp_path / "fix.db"
    ScanRepository(Database(db_file)).save_scan(scan)

    res_dry = runner.invoke(app, ["fix", scan.scan_id, "--dry-run", "--db", str(db_file)])
    assert res_dry.exit_code == 0
    assert target_file.read_text(encoding="utf-8") == original

    modified = apply_patches(tmp_path, patches)
    assert modified == ["app.py"]
    updated = target_file.read_text(encoding="utf-8")
    assert "yaml.safe_load(raw)" in updated
    assert "verify=True" in updated
