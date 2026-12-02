"""Diagnostic & rule-testing CLI commands (`scaudit doctor`, `scaudit rules test`)."""

from __future__ import annotations

import os
import platform
import shutil
import sys

import httpx
import typer
from rich.console import Console
from rich.table import Table

from scaudit.analyzers import (
    BanditAdapter,
    DepsAdapter,
    PythonAstAdapter,
    SecretsAdapter,
    SemgrepAdapter,
)
from scaudit.analyzers.rules_runner import run_custom_rule_tests
from scaudit.config import AppConfig, ExitCode
from scaudit.storage import Database

rules_app = typer.Typer(help="Manage and verify custom Semgrep rules in rules/.")


@rules_app.command("test")
def rules_test_command() -> None:
    """Run positive and negative test cases for custom Semgrep rules."""
    console = Console()
    report = run_custom_rule_tests()
    if report.passed:
        console.print(f"[bold green]Custom rule tests passed[/bold green] ({report.checks_run} rule(s) verified).")
        raise typer.Exit(int(ExitCode.CLEAN))
    console.print("[bold red]Custom rule tests failed:[/bold red]")
    for failure in report.failures:
        console.print(f"  - {failure}")
    raise typer.Exit(int(ExitCode.FINDINGS if report.checks_run > 0 else ExitCode.ERROR))


def doctor_command() -> None:
    """Check Python version, third-party analyzers, Windows pitfalls, and DB health."""
    console = Console()
    cfg = AppConfig()

    tbl = Table(title="SecureCodeAudit Environment Doctor")
    tbl.add_column("Check", style="bold")
    tbl.add_column("Status")
    tbl.add_column("Details / Version")
    tbl.add_column("Fix Hint")

    py_ok = sys.version_info >= (3, 11)
    tbl.add_row(
        "Python Runtime",
        "[green]OK[/green]" if py_ok else "[red]FAIL[/red]",
        f"{platform.python_version()} ({platform.system()})",
        "" if py_ok else "Upgrade to Python 3.11+.",
    )

    try:
        db = Database(cfg.db_path)
        db.initialize()
        tbl.add_row("SQLite Storage", "[green]OK[/green]", str(cfg.db_path), "")
    except Exception as exc:
        tbl.add_row("SQLite Storage", "[red]FAIL[/red]", str(exc), "Verify write permission to SCAUDIT_DATA_DIR.")

    for adapter in (
        BanditAdapter(),
        SemgrepAdapter(),
        SecretsAdapter(),
        DepsAdapter(),
        PythonAstAdapter(),
    ):
        ok, ver, hint = adapter.check_available()
        tbl.add_row(
            f"Analyzer: {adapter.name}",
            "[green]READY[/green]" if ok else "[yellow]MISSING[/yellow]",
            ver or "Unavailable",
            hint,
        )

    gitleaks_bin = shutil.which("gitleaks")
    tbl.add_row(
        "Optional: gitleaks",
        "[green]READY[/green]" if gitleaks_bin else "[dim]OPTIONAL[/dim]",
        gitleaks_bin or "Not installed (Tier 3 git history)",
        "" if gitleaks_bin else "winget install gitleaks (optional)",
    )

    try:
        with httpx.Client(timeout=4.0) as client:
            resp = client.post(
                "https://api.osv.dev/v1/querybatch",
                json={"queries": [{"package": {"ecosystem": "PyPI", "name": "pip"}, "version": "24.0"}]},
            )
        osv_ok = resp.status_code == 200
        osv_msg = f"HTTP {resp.status_code}"
    except Exception as exc:
        osv_ok = False
        osv_msg = str(exc)[:60]
    tbl.add_row(
        "OSV API Network",
        "[green]ONLINE[/green]" if osv_ok else "[yellow]OFFLINE[/yellow]",
        osv_msg,
        "" if osv_ok else "Run scans with `--offline` when air-gapped.",
    )

    if os.name == "nt":
        utf8_env = os.environ.get("PYTHONUTF8") == "1"
        tbl.add_row(
            "Windows UTF-8 Mode",
            "[green]OK[/green]" if utf8_env else "[cyan]AUTO[/cyan]",
            "PYTHONUTF8=1 injected by scaudit subprocesses" if not utf8_env else "PYTHONUTF8=1 globally set",
            "Set $env:PYTHONUTF8='1' if invoking tools manually outside scaudit.",
        )

    console.print(tbl)
