"""HTML page routes rendering Jinja2 templates for the local web dashboard."""

from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse

from scaudit.analyzers import (
    BanditAdapter,
    DepsAdapter,
    PythonAstAdapter,
    SecretsAdapter,
    SemgrepAdapter,
)
from scaudit.analyzers.semgrep_adapter import default_rules_dir
from scaudit.config import AppConfig
from scaudit.fixes.patcher import generate_patch_for_finding
from scaudit.reports import render_coding_guide
from scaudit.storage import Database, ScanRepository

pages_router = APIRouter()


def _repo(request: Request) -> ScanRepository:
    cfg: AppConfig = request.app.state.config
    return ScanRepository(Database(cfg.db_path))


def _render(request: Request, template_name: str, context: dict) -> HTMLResponse:
    templates = request.app.state.templates
    base_ctx = {
        "request": request,
        "csrf_token": getattr(request.state, "csrf_token", ""),
        "allow_local_path_scan": request.app.state.allow_local_path_scan,
    }
    base_ctx.update(context)
    return templates.TemplateResponse(request, template_name, base_ctx)


@pages_router.get("/", response_class=HTMLResponse)
def page_home(request: Request) -> HTMLResponse:
    repo = _repo(request)
    recent_scans = repo.list_scans(limit=12)
    return _render(
        request,
        "home.html",
        {
            "active_nav": "home",
            "recent_scans": recent_scans,
            "limits": request.app.state.config.ingest,
        },
    )


@pages_router.get("/jobs/{job_id}", response_class=HTMLResponse)
def page_job_live(request: Request, job_id: str) -> HTMLResponse:
    job = request.app.state.job_manager.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return _render(
        request,
        "scan_progress.html",
        {"active_nav": "home", "job": job},
    )


@pages_router.get("/scans/{scan_id}", response_class=HTMLResponse)
def page_scan_overview(request: Request, scan_id: str) -> HTMLResponse:
    scan = _repo(request).get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    owasp_counts: dict[str, int] = {}
    tool_counts: dict[str, int] = {}
    consensus_counts = {"Single-Tool": 0, "Multi-Tool (2+)": 0}
    for f in scan.findings:
        owasp_short = f.owasp_category.split(" - ", 1)[0] or "Other"
        owasp_counts[owasp_short] = owasp_counts.get(owasp_short, 0) + 1
        for tool in f.detected_by:
            tool_counts[tool] = tool_counts.get(tool, 0) + 1
        if f.consensus_count >= 2:
            consensus_counts["Multi-Tool (2+)"] += 1
        else:
            consensus_counts["Single-Tool"] += 1

    chart_payload = {
        "severity": scan.score_breakdown.severity_counts,
        "owasp": dict(sorted(owasp_counts.items())),
        "languages": scan.languages,
        "tools": tool_counts,
        "consensus": consensus_counts,
    }
    top_risky_files = [fe for fe in scan.files if fe.finding_count > 0][:10]
    heatmap_files = scan.files[:36]

    return _render(
        request,
        "overview.html",
        {
            "active_nav": "overview",
            "scan": scan,
            "chart_payload": chart_payload,
            "top_risky_files": top_risky_files,
            "heatmap_files": heatmap_files,
        },
    )


@pages_router.get("/scans/{scan_id}/findings", response_class=HTMLResponse)
def page_findings(
    request: Request,
    scan_id: str,
    severity: str | None = Query(None),
    cwe: str | None = Query(None),
    owasp: str | None = Query(None),
    tool: str | None = Query(None),
    file: str | None = Query(None),
    status: str | None = Query(None),
    q: str | None = Query(None),
    sort: str = Query("severity"),
    group_by: str = Query("none"),
) -> HTMLResponse:
    repo = _repo(request)
    scan = repo.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    filtered = repo.query_findings(
        scan_id,
        severity=severity or None,
        cwe_id=cwe or None,
        owasp_category=owasp or None,
        tool=tool or None,
        rel_path=file or None,
        triage_status=status or None,
        search=q or None,
        sort_by=sort,
    )

    grouped: dict[str, list] = defaultdict(list)
    if group_by == "file":
        for item in filtered:
            grouped[item.location.rel_path].append(item)
    elif group_by == "owasp":
        for item in filtered:
            grouped[item.owasp_category or "Other"].append(item)
    elif group_by == "cwe":
        for item in filtered:
            grouped[item.cwe_id or "General"].append(item)
    else:
        grouped["All Findings"] = filtered

    cwes = sorted({f.cwe_id for f in scan.findings if f.cwe_id})
    owasps = sorted({f.owasp_category.split(" - ", 1)[0] for f in scan.findings if f.owasp_category})
    tools = sorted({t for f in scan.findings for t in f.detected_by})

    return _render(
        request,
        "findings.html",
        {
            "active_nav": "findings",
            "scan": scan,
            "findings": filtered,
            "grouped": dict(grouped),
            "filters": {
                "severity": severity or "",
                "cwe": cwe or "",
                "owasp": owasp or "",
                "tool": tool or "",
                "file": file or "",
                "status": status or "",
                "q": q or "",
                "sort": sort,
                "group_by": group_by,
            },
            "options": {"cwes": cwes, "owasps": owasps, "tools": tools},
        },
    )


@pages_router.get("/scans/{scan_id}/findings/{finding_id}", response_class=HTMLResponse)
def page_finding_detail(request: Request, scan_id: str, finding_id: str) -> HTMLResponse:
    repo = _repo(request)
    scan = repo.get_scan(scan_id)
    found = repo.get_finding(finding_id)
    if scan is None or found is None or found[0] != scan_id:
        raise HTTPException(status_code=404, detail="Finding not found.")

    _, finding = found
    patch_suggestion = generate_patch_for_finding(finding)
    return _render(
        request,
        "detail.html",
        {
            "active_nav": "findings",
            "scan": scan,
            "finding": finding,
            "patch_suggestion": patch_suggestion,
        },
    )


@pages_router.get("/scans/{scan_id}/reports", response_class=HTMLResponse)
def page_reports(request: Request, scan_id: str) -> HTMLResponse:
    scan = _repo(request).get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    guide_md = render_coding_guide(scan, fmt="md")
    return _render(
        request,
        "reports.html",
        {"active_nav": "reports", "scan": scan, "guide_md": guide_md},
    )


@pages_router.get("/compare", response_class=HTMLResponse)
def page_compare(
    request: Request,
    scan_a: str | None = Query(None),
    scan_b: str | None = Query(None),
) -> HTMLResponse:
    repo = _repo(request)
    scans = repo.list_scans(limit=100)
    if not scan_a and not scan_b and len(scans) >= 2:
        scan_b = scans[0]["scan_id"]
        scan_a = scans[1]["scan_id"]

    comparison = repo.compare_scans(scan_a, scan_b) if (scan_a and scan_b) else None
    return _render(
        request,
        "compare.html",
        {
            "active_nav": "compare",
            "scans": scans,
            "scan_a": scan_a or "",
            "scan_b": scan_b or "",
            "comparison": comparison,
        },
    )


@pages_router.get("/history", response_class=HTMLResponse)
def page_history(request: Request) -> HTMLResponse:
    scans = _repo(request).list_scans(limit=100)
    ordered = list(reversed(scans))
    trend_payload = {
        "labels": [f"{s['project_name']} ({s['scan_id'][-6:]})" for s in ordered],
        "scores": [s["score"] for s in ordered],
    }
    return _render(
        request,
        "history.html",
        {"active_nav": "history", "scans": scans, "trend_payload": trend_payload},
    )


@pages_router.get("/settings", response_class=HTMLResponse)
def page_settings(request: Request) -> HTMLResponse:
    cfg: AppConfig = request.app.state.config
    tools = []
    for adapter in (
        BanditAdapter(),
        SemgrepAdapter(),
        SecretsAdapter(),
        DepsAdapter(),
        PythonAstAdapter(),
    ):
        ok, ver, hint = adapter.check_available()
        tools.append({"name": adapter.name, "available": ok, "version": ver, "hint": hint})

    rules_dir = default_rules_dir()
    rule_files = (
        [p.relative_to(rules_dir).as_posix() for p in sorted(rules_dir.rglob("*.y*ml"))]
        if rules_dir.exists()
        else []
    )
    return _render(
        request,
        "settings.html",
        {
            "active_nav": "settings",
            "config": cfg,
            "tools": tools,
            "rule_files": rule_files,
        },
    )
