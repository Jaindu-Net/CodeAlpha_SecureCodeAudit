"""CLI commands for viewing scan history, reports, findings, triage, and comparisons."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from scaudit.config import AppConfig, ExitCode
from scaudit.fixes import apply_patches, generate_patches_for_scan
from scaudit.normalize.schema import TriageStatus
from scaudit.reports import (
    render_coding_guide,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)
from scaudit.scoring.scorer import score_scan
from scaudit.storage import Database, ScanRepository

_TRIAGE_ALIASES: dict[str, TriageStatus] = {
    "open": TriageStatus.OPEN,
    "tp": TriageStatus.TRUE_POSITIVE,
    "true_positive": TriageStatus.TRUE_POSITIVE,
    "fp": TriageStatus.FALSE_POSITIVE,
    "false_positive": TriageStatus.FALSE_POSITIVE,
    "accepted": TriageStatus.ACCEPTED_RISK,
    "accepted_risk": TriageStatus.ACCEPTED_RISK,
}


def _get_repo(db_path: Path | None) -> ScanRepository:
    cfg = AppConfig(db_path=db_path) if db_path else AppConfig()
    return ScanRepository(Database(cfg.db_path))


def report_command(
    scan_id: str = typer.Argument(..., help="Scan ID to export."),
    fmt: str = typer.Option("md", "--format", help="html | md | json | sarif | guide"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to FILE."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Export an existing scan from SQLite to HTML, Markdown, JSON, SARIF, or Coding Guide."""
    console = Console(stderr=True)
    repo = _get_repo(db_path)
    scan = repo.get_scan(scan_id)
    if scan is None:
        console.print(f"[red]Scan not found: {scan_id}[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    norm = fmt.strip().lower()
    if norm == "json":
        text = render_json_report(scan)
    elif norm == "sarif":
        text = render_sarif_report(scan)
    elif norm == "md":
        text = render_markdown_report(scan)
    elif norm == "html":
        text = render_html_report(scan)
    elif norm == "guide":
        text = render_coding_guide(scan, fmt="md")
    else:
        console.print(f"[red]Unsupported format '{fmt}'. Choose: html, md, json, sarif, guide[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        console.print(f"[green]Exported {norm.upper()} report to {output}[/green]")
    else:
        typer.echo(text)


def history_command(
    limit: int = typer.Option(20, "--limit", min=1, max=200, help="Number of past scans to list."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """List past scans stored in the shared SQLite database."""
    console = Console()
    repo = _get_repo(db_path)
    rows = repo.list_scans(limit=limit)
    if not rows:
        console.print("No scans recorded yet. Run `scaudit scan <path>` first.")
        return

    tbl = Table(title="Scan History")
    tbl.add_column("Scan ID", no_wrap=True)
    tbl.add_column("Project")
    tbl.add_column("Grade", justify="center")
    tbl.add_column("Score", justify="right")
    tbl.add_column("Findings", justify="right")
    tbl.add_column("Files", justify="right")
    tbl.add_column("Created (UTC)", no_wrap=True)
    for row in rows:
        tbl.add_row(
            row["scan_id"],
            row["project_name"],
            row["grade"],
            f"{row['score']:.1f}",
            str(row["total_findings"]),
            str(row["total_files"]),
            row["created_at"],
        )
    console.print(tbl)


def show_command(
    finding_id: str = typer.Argument(..., help="Finding ID to inspect."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Display full details, snippet, CVSS, and remediation for one finding."""
    console = Console()
    repo = _get_repo(db_path)
    res = repo.get_finding(finding_id)
    if res is None:
        console.print(f"[red]Finding not found: {finding_id}[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    scan_id, f = res
    body = (
        f"[bold]{f.title}[/bold]\n"
        f"Scan: `{scan_id}` | File: `{f.location.rel_path}:{f.location.start_line}`\n"
        f"Severity: [bold]{f.severity.value.upper()}[/bold] | Confidence: {f.confidence.value} "
        f"(Consensus: {f.consensus_count} — {', '.join(f.detected_by)})\n"
        f"CWE: {f.cwe_id or '-'} ({f.cwe_name or '-'}) | OWASP: {f.owasp_category}\n"
        f"CVSS v{f.cvss_version}: {f.cvss_score} (`{f.cvss_vector}`)\n"
        f"Triage: {f.triage_status.value}" + (f" ({f.triage_comment})" if f.triage_comment else "")
    )
    console.print(Panel(body, title=f"Finding {f.id}", border_style="yellow"))
    if f.location.snippet_masked:
        console.print(Panel(f.location.snippet_masked, title="Masked Code Context"))
    if f.enrichment.why_dangerous:
        console.print(f"[bold]Why dangerous:[/bold] {f.enrichment.why_dangerous}")
    if f.enrichment.remediation_steps:
        console.print("[bold]Remediation steps:[/bold]")
        for step in f.enrichment.remediation_steps:
            console.print(f"  - {step}")


def compare_command(
    scan_a: str = typer.Argument(..., help="Baseline scan ID."),
    scan_b: str = typer.Argument(..., help="Target/newer scan ID."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Compare two scans to show New, Fixed, and Unchanged findings plus score drift."""
    console = Console()
    repo = _get_repo(db_path)
    diff = repo.compare_scans(scan_a, scan_b)
    if diff is None:
        console.print(f"[red]Could not load both scans ({scan_a}, {scan_b}).[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    sign = "+" if diff.score_delta >= 0 else ""
    console.print(
        Panel(
            f"Baseline `{diff.scan_a_id}` ({diff.grade_a}) -> Current `{diff.scan_b_id}` ({diff.grade_b})\n"
            f"Score Delta: [bold]{sign}{diff.score_delta}[/bold] | "
            f"New: [red]{len(diff.new_findings)}[/red] | "
            f"Fixed: [green]{len(diff.fixed_findings)}[/green] | "
            f"Unchanged: {len(diff.unchanged_findings)}",
            title="Scan Drift Comparison",
            border_style="cyan",
        )
    )
    for label, items, color in (
        ("New Findings", diff.new_findings, "red"),
        ("Fixed Findings", diff.fixed_findings, "green"),
    ):
        if items:
            tbl = Table(title=f"[{color}]{label}[/{color}]")
            tbl.add_column("Severity")
            tbl.add_column("Location")
            tbl.add_column("Title")
            for f in items[:25]:
                tbl.add_row(f.severity.value.upper(), f"{f.location.rel_path}:{f.location.start_line}", f.title)
            console.print(tbl)


def triage_command(
    finding_id: str = typer.Argument(..., help="Finding ID to triage."),
    status: str = typer.Option(..., "--status", help="open | tp | fp | accepted"),
    comment: str = typer.Option("", "--comment", help="Optional triage justification."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Update triage decision for a finding and refresh the scan's active security score."""
    console = Console()
    norm = status.strip().lower()
    if norm not in _TRIAGE_ALIASES:
        console.print("[red]Invalid --status. Choose: open, tp, fp, accepted[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    repo = _get_repo(db_path)
    found = repo.get_finding(finding_id)
    if found is None:
        console.print(f"[red]Finding not found: {finding_id}[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    scan_id, _ = found
    triage_val = _TRIAGE_ALIASES[norm]
    repo.set_triage(finding_id, triage_val, comment)

    # Recompute and persist updated score breakdown cleanly.
    scan = repo.get_scan(scan_id)
    if scan is not None:
        new_breakdown, new_files = score_scan(scan.findings, scan.files, scan.total_loc)
        with repo.db.connect() as conn:
            conn.execute(
                "UPDATE scans SET grade = ?, score = ?, score_breakdown_json = ? WHERE id = ?",
                (new_breakdown.grade, new_breakdown.score, new_breakdown.model_dump_json(), scan_id),
            )
            for fe in new_files:
                conn.execute(
                    "UPDATE files SET risk_score = ?, finding_count = ? WHERE scan_id = ? AND rel_path = ?",
                    (fe.risk_score, fe.finding_count, scan_id, fe.rel_path),
                )

    console.print(f"[green]Updated `{finding_id}` -> {triage_val.value}[/green]")


def fix_command(
    scan_id: str = typer.Argument(..., help="Scan ID to generate remediation patches for."),
    dry_run: bool = typer.Option(
        True,
        "--dry-run/--apply",
        help="Preview unified diff patches without modifying files (default --dry-run).",
    ),
    apply_changes: bool = typer.Option(
        False,
        "--apply",
        help="Apply safe single-line patches to the local target directory (requires confirmation).",
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Skip interactive confirmation prompt when --apply is set.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write generated unified diff patches to a .patch file.",
    ),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Generate unified diff remediation patches (`--dry-run` by default)."""
    console = Console()
    repo = _get_repo(db_path)
    scan = repo.get_scan(scan_id)
    if scan is None:
        console.print(f"[red]Scan not found: {scan_id}[/red]")
        raise typer.Exit(int(ExitCode.ERROR))

    candidate_root = Path(scan.target_display)
    target_root = candidate_root if candidate_root.is_dir() else None
    patches = generate_patches_for_scan(scan, target_root=target_root)

    if not patches:
        console.print("[yellow]No deterministic auto-patch suggestions matched this scan.[/yellow]")
        raise typer.Exit(int(ExitCode.CLEAN))

    combined_diff = "\n".join(p.unified_diff for p in patches if p.unified_diff)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(combined_diff, encoding="utf-8")
        console.print(f"[green]Wrote {len(patches)} patch suggestion(s) to {output}[/green]")
    else:
        for p in patches:
            console.print(f"[bold cyan]{p.rel_path}:{p.line}[/bold cyan] — {p.rationale}")
            console.print(p.unified_diff)

    do_apply = apply_changes or (not dry_run)
    if do_apply:
        if target_root is None:
            console.print("[red]Cannot --apply patches: original target is not a local directory on disk.[/red]")
            raise typer.Exit(int(ExitCode.ERROR))
        if not yes:
            confirmed = typer.confirm(f"Apply {len(patches)} patch(es) to files inside {target_root}?")
            if not confirmed:
                console.print("Aborted — no source files were modified.")
                raise typer.Exit(int(ExitCode.CLEAN))
        modified = apply_patches(target_root, patches)
        console.print(f"[bold green]Applied patches to {len(modified)} file(s): {', '.join(modified)}[/bold green]")
