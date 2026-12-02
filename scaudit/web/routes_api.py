"""JSON, upload, SSE streaming, triage, and export API endpoints."""

from __future__ import annotations

import asyncio
import json
import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from scaudit.analyzers import (
    BanditAdapter,
    DepsAdapter,
    PythonAstAdapter,
    SecretsAdapter,
    SemgrepAdapter,
)
from scaudit.config import AppConfig
from scaudit.core.ingest import (
    IngestError,
    cleanup_stale_sandboxes,
    ingest_archive,
    ingest_local_path,
    ingest_uploaded_files,
    is_supported_archive,
)
from scaudit.normalize.schema import TargetType, TriageStatus
from scaudit.reports import (
    render_coding_guide,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)
from scaudit.scoring.scorer import score_scan
from scaudit.storage import Database, ScanRepository

api_router = APIRouter()


class LocalPathScanRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=1000)
    tools: list[str] | None = None
    offline: bool = False


class TriageRequest(BaseModel):
    status: TriageStatus
    comment: str = ""


class BulkTriageRequest(BaseModel):
    finding_ids: list[str] = Field(..., min_length=1)
    status: TriageStatus
    comment: str = ""


def _repo(request: Request) -> ScanRepository:
    cfg: AppConfig = request.app.state.config
    return ScanRepository(Database(cfg.db_path))


def _recompute_scan_score(repo: ScanRepository, scan_id: str) -> dict | None:
    scan = repo.get_scan(scan_id)
    if scan is None:
        return None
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
    return new_breakdown.model_dump()


@api_router.get("/health")
def api_health(request: Request) -> dict:
    """Return installed tool status and limits."""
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
    return {
        "status": "ok",
        "allow_local_path_scan": request.app.state.allow_local_path_scan,
        "limits": {
            "max_archive_bytes": cfg.ingest.max_archive_bytes,
            "max_total_bytes": cfg.ingest.max_total_bytes,
            "max_single_file_bytes": cfg.ingest.max_single_file_bytes,
            "max_file_count": cfg.ingest.max_file_count,
            "tool_timeout_seconds": cfg.tool_timeout_seconds,
        },
        "tools": tools,
    }


@api_router.post("/scans/upload")
async def api_upload_scan(
    request: Request,
    files: list[UploadFile] = File(...),
    relative_paths: list[str] | None = Form(None),
    project_name: str = Form("uploaded-project"),
    tools: str = Form(""),
    offline: bool = Form(False),
) -> JSONResponse:
    """Accept single/multiple files, folder trees, or .zip/.tar.gz archive and start scan."""
    cfg: AppConfig = request.app.state.config
    cleanup_stale_sandboxes(cfg.sandbox_root)
    tool_list = [t.strip() for t in tools.split(",") if t.strip()] or None

    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")

    try:
        # Handle single archive upload directly via safe archive extractor.
        if len(files) == 1 and files[0].filename and is_supported_archive(Path(files[0].filename)):
            upload = files[0]
            tmp_dir = cfg.sandbox_root / f"upl_{uuid.uuid4().hex[:10]}"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            archive_path = tmp_dir / Path(upload.filename).name
            written = 0
            try:
                with archive_path.open("wb") as fp:
                    while True:
                        chunk = await upload.read(64 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > cfg.ingest.max_archive_bytes:
                            raise HTTPException(status_code=413, detail="Archive exceeds upload size limit.")
                        fp.write(chunk)
                ingested = ingest_archive(
                    archive_path,
                    project_name=project_name if project_name != "uploaded-project" else None,
                    limits=cfg.ingest,
                    sandbox_root=cfg.sandbox_root,
                )
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        else:
            staged: list[tuple[str, bytes]] = []
            total = 0
            for idx, upload in enumerate(files):
                rel = (
                    relative_paths[idx]
                    if relative_paths and idx < len(relative_paths) and relative_paths[idx]
                    else (upload.filename or f"file_{idx}")
                )
                content = await upload.read()
                if len(content) > cfg.ingest.max_single_file_bytes:
                    raise HTTPException(status_code=413, detail=f"File '{rel}' exceeds single-file limit.")
                total += len(content)
                if total > cfg.ingest.max_total_bytes:
                    raise HTTPException(status_code=413, detail="Total upload size exceeds limit.")
                staged.append((rel, content))

            inferred_type = (
                TargetType.FILE
                if len(staged) == 1
                else (TargetType.FOLDER if relative_paths else TargetType.FILES)
            )
            ingested = ingest_uploaded_files(
                staged,
                project_name=project_name or "uploaded-project",
                target_type=inferred_type,
                limits=cfg.ingest,
                sandbox_root=cfg.sandbox_root,
            )
    except IngestError as exc:
        raise HTTPException(status_code=400, detail=f"{exc.reason_code}: {exc.message}") from exc

    job = request.app.state.job_manager.start_job(
        ingested,
        tools=tool_list,
        offline=offline,
        run_sync=request.app.state.run_jobs_sync,
    )
    return JSONResponse(
        {
            "job_id": job.job_id,
            "scan_id": job.scan_id,
            "status": job.status,
            "live_url": f"/jobs/{job.job_id}",
        },
        status_code=202 if not request.app.state.run_jobs_sync else 200,
    )


@api_router.post("/scans/local-path")
def api_local_path_scan(request: Request, body: LocalPathScanRequest) -> JSONResponse:
    """Scan a local path on disk (strictly disabled when dashboard binds remotely)."""
    if not request.app.state.allow_local_path_scan:
        raise HTTPException(
            status_code=403,
            detail="Local filesystem path scanning is disabled when bound to a non-loopback interface.",
        )
    cfg: AppConfig = request.app.state.config
    cleanup_stale_sandboxes(cfg.sandbox_root)
    try:
        ingested = ingest_local_path(
            Path(body.path),
            limits=cfg.ingest,
            sandbox_root=cfg.sandbox_root,
        )
    except IngestError as exc:
        raise HTTPException(status_code=400, detail=f"{exc.reason_code}: {exc.message}") from exc

    job = request.app.state.job_manager.start_job(
        ingested,
        tools=body.tools,
        offline=body.offline,
        run_sync=request.app.state.run_jobs_sync,
    )
    return JSONResponse(
        {
            "job_id": job.job_id,
            "scan_id": job.scan_id,
            "status": job.status,
            "live_url": f"/jobs/{job.job_id}",
        },
        status_code=202 if not request.app.state.run_jobs_sync else 200,
    )


@api_router.get("/jobs/{job_id}")
def api_job_status(request: Request, job_id: str) -> dict:
    job = request.app.state.job_manager.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return {
        "job_id": job.job_id,
        "project_name": job.project_name,
        "status": job.status,
        "scan_id": job.scan_id,
        "error": job.error,
        "events": job.events,
    }


@api_router.get("/jobs/{job_id}/events")
async def api_job_events(request: Request, job_id: str) -> StreamingResponse:
    job = request.app.state.job_manager.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")

    async def _event_stream():
        history, queue, done = job.subscribe()
        for item in history:
            yield f"data: {json.dumps(item)}\n\n"
        if done:
            return
        while True:
            if await request.is_disconnected():
                break
            try:
                item = await asyncio.wait_for(queue.get(), timeout=15.0)
            except TimeoutError:
                yield ": keepalive\n\n"
                continue
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(_event_stream(), media_type="text/event-stream")


@api_router.get("/scans")
def api_list_scans(request: Request, limit: int = 50, offset: int = 0) -> dict:
    return {"scans": _repo(request).list_scans(limit=limit, offset=offset)}


@api_router.get("/scans/{scan_id}")
def api_get_scan(request: Request, scan_id: str) -> dict:
    scan = _repo(request).get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan.model_dump()


@api_router.delete("/scans/{scan_id}")
def api_delete_scan(request: Request, scan_id: str) -> dict:
    deleted = _repo(request).delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True, "scan_id": scan_id}


@api_router.post("/findings/{finding_id}/triage")
def api_triage_finding(request: Request, finding_id: str, body: TriageRequest) -> dict:
    repo = _repo(request)
    found = repo.get_finding(finding_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    scan_id, _ = found
    repo.set_triage(finding_id, body.status, body.comment)
    breakdown = _recompute_scan_score(repo, scan_id)
    return {"updated": True, "finding_id": finding_id, "status": body.status.value, "score_breakdown": breakdown}


@api_router.post("/findings/bulk-triage")
def api_bulk_triage(request: Request, body: BulkTriageRequest) -> dict:
    repo = _repo(request)
    affected_scans: set[str] = set()
    for fid in body.finding_ids:
        found = repo.get_finding(fid)
        if found is not None:
            affected_scans.add(found[0])
    count = repo.bulk_triage(body.finding_ids, body.status, body.comment)
    for sid in affected_scans:
        _recompute_scan_score(repo, sid)
    return {"updated_count": count, "status": body.status.value}


@api_router.get("/scans/{scan_id}/export/{fmt}")
def api_export_report(request: Request, scan_id: str, fmt: str) -> Response:
    scan = _repo(request).get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    norm = fmt.strip().lower()
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in scan.project_name)
    if norm == "json":
        return Response(
            render_json_report(scan),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_{scan.scan_id}.json"'},
        )
    if norm == "sarif":
        return Response(
            render_sarif_report(scan),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_{scan.scan_id}.sarif.json"'},
        )
    if norm == "md":
        return Response(
            render_markdown_report(scan),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_{scan.scan_id}.md"'},
        )
    if norm == "html":
        return Response(
            render_html_report(scan),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_{scan.scan_id}.html"'},
        )
    if norm == "guide-md":
        return Response(
            render_coding_guide(scan, fmt="md"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_secure_guide.md"'},
        )
    if norm == "guide-html":
        return Response(
            render_coding_guide(scan, fmt="html"),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}_secure_guide.html"'},
        )
    raise HTTPException(status_code=400, detail=f"Unsupported export format: {fmt}")
