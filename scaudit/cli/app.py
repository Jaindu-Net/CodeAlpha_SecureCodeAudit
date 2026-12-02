"""Root Typer application registering all SecureCodeAudit CLI commands."""

from __future__ import annotations

import typer

from scaudit import __version__
from scaudit.cli.cmd_dashboard import dashboard_command
from scaudit.cli.cmd_ops import doctor_command, rules_app
from scaudit.cli.cmd_results import (
    compare_command,
    fix_command,
    history_command,
    report_command,
    show_command,
    triage_command,
)
from scaudit.cli.cmd_scan import scan_command

app = typer.Typer(
    name="scaudit",
    help="SecureCodeAudit — Local, privacy-first static security code review platform.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"SecureCodeAudit {__version__}")
        raise typer.Exit(0)


@app.callback()
def root_options(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show SecureCodeAudit version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """SecureCodeAudit CLI entrypoint."""
    del version


app.command("scan")(scan_command)
app.command("dashboard")(dashboard_command)
app.command("report")(report_command)
app.command("history")(history_command)
app.command("show")(show_command)
app.command("compare")(compare_command)
app.command("triage")(triage_command)
app.command("fix")(fix_command)
app.command("doctor")(doctor_command)
app.add_typer(rules_app, name="rules")


def main() -> None:
    """Console script entry point registered in pyproject.toml."""
    app()


if __name__ == "__main__":
    main()
