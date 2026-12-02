"""`scaudit dashboard` command launching the local FastAPI web UI."""

from __future__ import annotations

import ipaddress
import threading
import webbrowser
from pathlib import Path

import typer
import uvicorn
from rich.console import Console

from scaudit.config import AppConfig, ExitCode


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower()
    if norm in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def dashboard_command(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind interface (default loopback only)."),
    port: int = typer.Option(8080, "--port", min=1, max=65535, help="HTTP port."),
    open_browser: bool = typer.Option(False, "--open", help="Open dashboard URL in default browser."),
    allow_remote: bool = typer.Option(
        False,
        "--allow-remote",
        help="Explicitly allow binding beyond loopback (disables local-path scanning).",
    ),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite database path."),
) -> None:
    """Start the local SecureCodeAudit web dashboard."""
    console = Console()
    loopback = _is_loopback_host(host)

    if not loopback and not allow_remote:
        console.print(
            "[bold red]Refusing non-loopback bind without --allow-remote.[/bold red]\n"
            "By default SecureCodeAudit only listens on 127.0.0.1 for security. "
            "Pass `--allow-remote` if you intentionally want to expose the dashboard on another interface."
        )
        raise typer.Exit(int(ExitCode.ERROR))

    if not loopback:
        console.print(
            f"[bold yellow]SECURITY WARNING:[/bold yellow] Binding dashboard to non-loopback interface `{host}:{port}`.\n"
            "Local filesystem path scanning has been automatically DISABLED in remote mode."
        )

    from scaudit.web.app import create_app  # noqa: PLC0415

    cfg = AppConfig(db_path=db_path) if db_path else AppConfig()
    fastapi_app = create_app(config=cfg, allow_local_path_scan=loopback)

    display_host = "127.0.0.1" if host == "0.0.0.0" else host  # noqa: S104
    url = f"http://{display_host}:{port}"
    console.print(f"[bold cyan]SecureCodeAudit Dashboard[/bold cyan] running at [link={url}]{url}[/link]")

    if open_browser:
        threading.Timer(0.9, lambda: webbrowser.open(url)).start()

    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")
