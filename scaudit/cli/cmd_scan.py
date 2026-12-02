"""`scaudit scan` CLI command with Rich reporting and CI exit codes."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from scaudit.config import AppConfig, ExitCode
from scaudit.core.ingest import IngestError, cleanup_stale_sandboxes, ingest_local_path
from scaudit.core.pipeline import ScanOptions, run_scan_pipeline
from scaudit.normalize.schema import ScanResult, Severity, TriageStatus
from scaudit.reports import (
    render_coding_guide,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)
from scaudit.storage import Database, ScanRepository

_FORMAT_CHOICES = {"table", "json", "sarif", "md", "html", "guide"}
_FAIL_ON_CHOICES = {s.value: s for s in Severity if s != Severity.INFO}


def _parse_severity(raw: str | None, *, allow_info: bool = True) -> Severity | None:
    if raw is None:
        return None
    norm = raw.strip().lower()
    valid = {s.value: s for s in Severity} if allow_info else _FAIL_ON_CHOICES
    if norm not in valid:
        allowed = ", ".join(valid)
        raise typer.BadParameter(f"Invalid severity '{raw}'. Choose one of: {allowed}")
    return valid[norm]


def _render_rich_summary(console: Console, scan: ScanResult, min_sev: Severity) -> None:
    sb = scan.score_breakdown
    grade_color = {
        "A": "bold green",
        "B": "bold cyan",
        "C": "bold yellow",
        "D": "bold orange3",
        "F": "bold red",
    }.get(sb.grade, "bold white")

    header = (
        f"[bold]{scan.project_name}[/bold] (`{scan.scan_id}`)\n"
        f"Grade: [{grade_color}]{sb.grade}[/{grade_color}] ({sb.score}/100)  |  "
        f"Files: {scan.total_files} ({scan.total_loc} LOC)  |  "
        f"Skipped: {len(scan.skipped_files)}  |  Duration: {scan.duration_ms} ms"
    )
    console.print(Panel(header, title="SecureCodeAudit Summary", border_style="cyan"))

    sev_tbl = Table(title="Findings by Severity", show_lines=False)
    for col, style in (
        ("Critical", "red"),
        ("High", "bright_red"),
        ("Medium", "yellow"),
        ("Low", "blue"),
        ("Info", "dim"),
    ):
        sev_tbl.add_column(col, justify="center", style=style)
    sev_tbl.add_row(
        str(sb.severity_counts.get("critical", 0)),
        str(sb.severity_counts.get("high", 0)),
        str(sb.severity_counts.get("medium", 0)),
        str(sb.severity_counts.get("low", 0)),
        str(sb.severity_counts.get("info", 0)),
    )
    console.print(sev_tbl)

    tool_tbl = Table(title="Analyzers")
    tool_tbl.add_column("Tool", style="bold")
    tool_tbl.add_column("Status")
    tool_tbl.add_column("Findings", justify="right")
    tool_tbl.add_column("Duration", justify="right")
    tool_tbl.add_column("Notes")
    for tr in scan.tool_runs:
        tool_tbl.add_row(
            tr.tool_name,
            tr.status.value,
            str(tr.finding_count),
            f"{tr.duration_ms} ms",
            tr.error_message[:70] if tr.error_message else "-",
        )
    console.print(tool_tbl)

    filtered = [f for f in scan.findings if f.severity.rank >= min_sev.rank]
    if filtered:
        f_tbl = Table(title=f"Top Findings (showing up to 20 of {len(filtered)})")
        f_tbl.add_column("ID", no_wrap=True)
        f_tbl.add_column("Severity", no_wrap=True)
        f_tbl.add_column("CWE / OWASP", no_wrap=True)
        f_tbl.add_column("Location")
        f_tbl.add_column("Title")
        f_tbl.add_column("Tools")
        for f in filtered[:20]:
            f_tbl.add_row(
                f.id,
                f.severity.value.upper(),
                f"{f.cwe_id or '-'} / {f.owasp_category.split(' ', 1)[0]}",
                f"{f.location.rel_path}:{f.location.start_line}",
                f.title[:52],
                ", ".join(f.detected_by),
            )
        console.print(f_tbl)
    else:
        console.print("[green]No findings matched the active severity filter.[/green]")


def _format_output(scan: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return render_json_report(scan)
    if fmt == "sarif":
        return render_sarif_report(scan)
    if fmt == "md":
        return render_markdown_report(scan)
    if fmt == "html":
        return render_html_report(scan)
    if fmt == "guide":
        return render_coding_guide(scan, fmt="md")
    raise ValueError(f"Unsupported report format: {fmt}")


def scan_command(
    target: Path = typer.Argument(..., help="Path to a code file, folder, git repo, or .zip/.tar.gz archive."),
    tools: str | None = typer.Option(
        None,
        "--tools",
        help="Comma-separated analyzers: bandit,semgrep,secrets,deps,ast_python",
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Disable network lookups (skips online OSV dependency checks).",
    ),
    fmt: str = typer.Option(
        "table",
        "--format",
        help="Output format: table, json, sarif, md, html, guide",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write rendered output to FILE instead of stdout.",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if active findings meet or exceed: low, medium, high, critical.",
    ),
    min_severity: str = typer.Option(
        "info",
        "--min-severity",
        help="Minimum severity displayed in table output: info, low, medium, high, critical.",
    ),
    timeout: int = typer.Option(
        120,
        "--timeout",
        min=5,
        max=600,
        help="Per-analyzer timeout in seconds.",
    ),
    db_path: Path | None = typer.Option(
        None,
        "--db",
        help="Override SQLite database file path.",
    ),
) -> None:
    """Statically scan a file, folder, archive, or repository without executing it."""
    console = Console(stderr=True if (fmt != "table" and output is None) else False)
    norm_fmt = fmt.strip().lower()
    if norm_fmt not in _FORMAT_CHOICES:
        console.print(f"[red]Unsupported --format '{fmt}'. Choose: {', '.join(sorted(_FORMAT_CHOICES))}[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    try:
        fail_sev = _parse_severity(fail_on, allow_info=False)
        min_sev = _parse_severity(min_severity, allow_info=True) or Severity.INFO
    except typer.BadParameter as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(int(ExitCode.ERROR)) from exc

    cfg = AppConfig(db_path=db_path) if db_path else AppConfig()
    cleanup_stale_sandboxes(cfg.sandbox_root)
    repo = ScanRepository(Database(cfg.db_path))

    tool_list = [t.strip() for t in tools.split(",") if t.strip()] if tools else None
    opts = ScanOptions(tools=tool_list, offline=offline, timeout_s=timeout)

    try:
        with ingest_local_path(target, limits=cfg.ingest, sandbox_root=cfg.sandbox_root) as ingested:
            scan = run_scan_pipeline(ingested, repo=repo, options=opts, config=cfg)
    except IngestError as exc:
        console.print(f"[red]Ingest rejected ({exc.reason_code}):[/red] {exc.message}")
        raise typer.Exit(int(ExitCode.ERROR)) from exc
    except Exception as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(int(ExitCode.ERROR)) from exc

    if norm_fmt == "table":
        _render_rich_summary(console, scan, min_sev)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(render_markdown_report(scan), encoding="utf-8")
            console.print(f"[green]Saved Markdown summary to {output}[/green]")
    else:
        rendered = _format_output(scan, norm_fmt)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            console.print(f"[green]Wrote {norm_fmt.upper()} report to {output}[/green]")
        else:
            typer.echo(rendered)

    if fail_sev is not None:
        triaged_away = {TriageStatus.FALSE_POSITIVE, TriageStatus.ACCEPTED_RISK}
        triggered = any(
            f.severity.rank >= fail_sev.rank and f.triage_status not in triaged_away
            for f in scan.findings
        )
        if triggered:
            raise typer.Exit(int(ExitCode.FINDINGS))

    raise typer.Exit(int(ExitCode.CLEAN))
