"""FastAPI web dashboard tests covering uploads, CSRF, upload limits, XSS, and remote guards."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from scaudit.config import AppConfig, IngestLimits
from scaudit.web.app import create_app


def _make_client(tmp_path: Path, *, allow_local: bool = True, max_archive: int = 5 * 1024 * 1024) -> TestClient:
    cfg = AppConfig(
        db_path=tmp_path / "web.db",
        sandbox_root=tmp_path / "sbx",
        ingest=IngestLimits(max_archive_bytes=max_archive, max_total_bytes=max_archive),
    )
    app = create_app(config=cfg, allow_local_path_scan=allow_local, run_jobs_sync=True)
    return TestClient(app)


def _csrf_headers(client: TestClient) -> dict[str, str]:
    # GET / issues the scaudit_csrf cookie cleanly
    client.get("/")
    token = client.cookies.get("scaudit_csrf", "")
    return {"X-CSRF-Token": token}


def test_csrf_required_on_state_changing_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    resp = client.post("/api/scans/local-path", json={"path": str(tmp_path)})
    assert resp.status_code == 403


def test_remote_mode_disables_local_path_scanning(tmp_path: Path) -> None:
    client = _make_client(tmp_path, allow_local=False)
    headers = _csrf_headers(client)
    resp = client.post("/api/scans/local-path", json={"path": str(tmp_path)}, headers=headers)
    assert resp.status_code == 403


def test_upload_size_limit_returns_413(tmp_path: Path) -> None:
    client = _make_client(tmp_path, max_archive=256)
    headers = _csrf_headers(client)
    oversized = b"x" * 1024
    resp = client.post(
        "/api/scans/upload",
        headers=headers,
        files=[("files", ("big.py", oversized, "text/plain"))],
        data={"tools": "ast_python", "offline": "true"},
    )
    assert resp.status_code == 413


def test_upload_zip_and_render_overview_findings_detail_with_xss_escape(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    headers = _csrf_headers(client)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "app/xss.py",
            'import pickle\n'
            'def bad(raw):\n'
            '    msg = "<script>alert(999)</script>"\n'
            '    return pickle.loads(raw)\n',
        )
    buf.seek(0)

    resp = client.post(
        "/api/scans/upload",
        headers=headers,
        files=[("files", ("demo.zip", buf.getvalue(), "application/zip"))],
        data={"tools": "ast_python,secrets", "offline": "true"},
    )
    assert resp.status_code == 200
    body = resp.json()
    scan_id = body["scan_id"]
    assert scan_id

    # Overview, findings, detail, reports, history, settings all render 200 OK
    ov = client.get(f"/scans/{scan_id}")
    assert ov.status_code == 200
    assert "demo" in ov.text
    assert "<script>alert(999)</script>" not in ov.text

    flist = client.get(f"/scans/{scan_id}/findings")
    assert flist.status_code == 200

    scan_json = client.get(f"/api/scans/{scan_id}").json()
    finding_id = scan_json["findings"][0]["id"]
    detail = client.get(f"/scans/{scan_id}/findings/{finding_id}")
    assert detail.status_code == 200
    # Pygments escapes <script>alert(999)</script> safely
    assert "<script>alert(999)</script>" not in detail.text

    # Triage via API + check CSP header
    tr = client.post(
        f"/api/findings/{finding_id}/triage",
        headers=headers,
        json={"status": "false_positive", "comment": "Test note"},
    )
    assert tr.status_code == 200
    assert tr.headers["Content-Security-Policy"].startswith("default-src 'self'")

    assert client.get(f"/scans/{scan_id}/reports").status_code == 200
    assert client.get("/history").status_code == 200
    assert client.get("/settings").status_code == 200
    assert client.get("/api/health").status_code == 200
