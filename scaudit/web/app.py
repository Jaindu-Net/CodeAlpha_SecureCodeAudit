"""FastAPI application factory with CSRF protection, security headers, and offline assets."""

from __future__ import annotations

import hmac
import json
import secrets
from pathlib import Path
from typing import Any, cast

import jinja2
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import TextLexer, get_lexer_for_filename
from pygments.util import ClassNotFound
from starlette.middleware.base import RequestResponseEndpoint

from scaudit.config import AppConfig
from scaudit.web.state import ScanJobManager

_WEB_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _WEB_DIR / "templates"
_STATIC_DIR = _WEB_DIR / "static"

_CSRF_COOKIE = "scaudit_csrf"
_CSRF_HEADER = "x-csrf-token"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _safe_json_for_script(value: Any) -> Markup:
    """Serialize JSON safely for <script type='application/json'> preventing </script> breakout."""
    raw = json.dumps(value)
    return Markup(raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))  # noqa: S704


def render_bullet_list(items: list[str], *, mono: bool = False) -> Markup:
    """Render an unordered list cleanly with XSS-safe escaping."""
    cls_attr = ' class="mono"' if mono else ""
    lis = "".join(f"<li{cls_attr}>{escape(item)}</li>" for item in items)
    return Markup(f"<ul>{lis}</ul>")  # noqa: S704


def render_highlighted_snippet(
    snippet_masked: str,
    rel_path: str,
    start_line: int,
    end_line: int,
) -> Markup:
    """Syntax-highlight a masked snippet via Pygments with strict XSS escaping."""
    if not snippet_masked:
        return Markup("<div class='muted'>No source snippet available.</div>")

    parsed_lines: list[tuple[int, str]] = []
    fallback_num = max(1, start_line)
    for raw_line in snippet_masked.splitlines():
        if ": " in raw_line and raw_line.split(": ", 1)[0].strip().isdigit():
            num_str, code_part = raw_line.split(": ", 1)
            parsed_lines.append((int(num_str.strip()), code_part))
        else:
            parsed_lines.append((fallback_num, raw_line))
            fallback_num += 1

    plain_code = "\n".join(code for _, code in parsed_lines)
    try:
        lexer = get_lexer_for_filename(rel_path, stripnl=False)
    except ClassNotFound:
        lexer = TextLexer(stripnl=False)

    formatter = HtmlFormatter(nowrap=True)
    highlighted_html = highlight(plain_code, lexer, formatter)
    rendered_lines = highlighted_html.splitlines()
    while len(rendered_lines) < len(parsed_lines):
        rendered_lines.append("")

    rows: list[str] = ['<div class="codehilite code-table">']
    for (ln, _), html_line in zip(parsed_lines, rendered_lines, strict=False):
        is_vuln = start_line <= ln <= end_line
        row_cls = "code-row vuln-line" if is_vuln else "code-row"
        rows.append(
            f'<div class="{row_cls}">'
            f'<span class="line-no">{ln}</span>'
            f'<span class="line-code">{html_line or "&nbsp;"}</span>'
            f"</div>"
        )
    rows.append("</div>")
    return Markup("".join(rows))  # noqa: S704


def _register_security_middleware(app: FastAPI, *, max_upload_bytes: int) -> None:
    """Attach security headers, issue CSRF cookies, and verify CSRF on state changes."""

    @app.middleware("http")
    async def _security_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        cookie_token = request.cookies.get(_CSRF_COOKIE)
        if not cookie_token:
            cookie_token = secrets.token_urlsafe(32)
        request.state.csrf_token = cookie_token

        # Reject oversized uploads early before reading body into memory.
        content_len = request.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_upload_bytes:
            return JSONResponse(
                {"detail": f"Request payload exceeds maximum limit ({max_upload_bytes} bytes)."},
                status_code=413,
            )

        if request.method not in _SAFE_METHODS:
            header_token = request.headers.get(_CSRF_HEADER, "")
            if not header_token or not hmac.compare_digest(header_token, cookie_token):
                return JSONResponse({"detail": "Invalid or missing CSRF token."}, status_code=403)

        response = await call_next(request)
        if not request.cookies.get(_CSRF_COOKIE):
            response.set_cookie(
                key=_CSRF_COOKIE,
                value=cookie_token,
                httponly=False,
                samesite="strict",
                path="/",
            )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response


def create_app(
    *,
    config: AppConfig | None = None,
    allow_local_path_scan: bool = True,
    run_jobs_sync: bool = False,
) -> FastAPI:
    """Create and configure the SecureCodeAudit FastAPI web application."""
    cfg = config or AppConfig()
    app = FastAPI(title="SecureCodeAudit", docs_url=None, redoc_url=None)

    jinja_env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=jinja2.select_autoescape(enabled_extensions=("html", "xml"), default=True),
    )
    jinja_env.filters["safe_json"] = _safe_json_for_script
    jinja_globals = cast(dict[str, Any], jinja_env.globals)
    jinja_globals["highlight_snippet"] = render_highlighted_snippet
    jinja_globals["bullet_list"] = render_bullet_list
    templates = Jinja2Templates(env=jinja_env)

    app.state.config = cfg
    app.state.allow_local_path_scan = allow_local_path_scan
    app.state.run_jobs_sync = run_jobs_sync
    app.state.templates = templates
    app.state.job_manager = ScanJobManager(cfg)

    max_req_bytes = max(cfg.ingest.max_archive_bytes, cfg.ingest.max_total_bytes) + (2 * 1024 * 1024)
    _register_security_middleware(app, max_upload_bytes=max_req_bytes)
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    from scaudit.web.routes_api import api_router  # noqa: PLC0415
    from scaudit.web.routes_pages import pages_router  # noqa: PLC0415

    app.include_router(api_router, prefix="/api")
    app.include_router(pages_router)
    return app
