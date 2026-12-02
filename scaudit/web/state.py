"""In-memory background scan job tracking and SSE progress streaming."""

from __future__ import annotations

import asyncio
import threading
import uuid
from dataclasses import dataclass, field

from scaudit.config import AppConfig
from scaudit.core.ingest import IngestResult
from scaudit.core.pipeline import ScanOptions, run_scan_pipeline
from scaudit.storage import Database, ScanRepository


@dataclass(slots=True)
class ScanJob:
    """Lifecycle and event stream state for one asynchronous dashboard scan."""

    job_id: str
    project_name: str
    status: str = "queued"
    scan_id: str | None = None
    error: str | None = None
    events: list[dict] = field(default_factory=list)
    _subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict | None]]] = field(
        default_factory=list
    )
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def push_event(self, payload: dict) -> None:
        with self._lock:
            self.events.append(payload)
            subscribers = list(self._subscribers)
        for loop, queue in subscribers:
            loop.call_soon_threadsafe(queue.put_nowait, payload)

    def finish(self, *, scan_id: str | None = None, error: str | None = None) -> None:
        with self._lock:
            if error:
                self.status = "failed"
                self.error = error
                end_event = {"event": "failed", "error": error}
            else:
                self.status = "completed"
                self.scan_id = scan_id
                end_event = {"event": "done", "scan_id": scan_id}
            self.events.append(end_event)
            subscribers = list(self._subscribers)
        for loop, queue in subscribers:
            loop.call_soon_threadsafe(queue.put_nowait, end_event)
            loop.call_soon_threadsafe(queue.put_nowait, None)

    def subscribe(self) -> tuple[list[dict], asyncio.Queue[dict | None], bool]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict | None] = asyncio.Queue()
        with self._lock:
            history = list(self.events)
            done = self.status in {"completed", "failed"}
            if not done:
                self._subscribers.append((loop, queue))
        return history, queue, done


class ScanJobManager:
    """Thread-safe registry launching background static scans from the web UI."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def get_job(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def start_job(
        self,
        ingest: IngestResult,
        *,
        tools: list[str] | None = None,
        offline: bool = False,
        run_sync: bool = False,
    ) -> ScanJob:
        """Start a scan job (async worker thread by default, or sync for deterministic tests)."""
        job_id = f"job_{uuid.uuid4().hex[:10]}"
        job = ScanJob(job_id=job_id, project_name=ingest.project_name, status="running")
        with self._lock:
            self._jobs[job_id] = job

        def _worker() -> None:
            repo = ScanRepository(Database(self.config.db_path))
            opts = ScanOptions(
                tools=tools,
                offline=offline,
                timeout_s=self.config.tool_timeout_seconds,
                progress_callback=job.push_event,
            )
            try:
                with ingest:
                    result = run_scan_pipeline(
                        ingest,
                        repo=repo,
                        options=opts,
                        config=self.config,
                    )
                job.finish(scan_id=result.scan_id)
            except Exception as exc:
                job.finish(error=str(exc))

        if run_sync:
            _worker()
        else:
            t = threading.Thread(target=_worker, name=f"scaudit-{job_id}", daemon=True)
            t.start()
        return job
