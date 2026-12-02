"""End-to-end static analysis pipeline orchestrator."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from scaudit.analyzers import (
    AnalyzerAdapter,
    BanditAdapter,
    DepsAdapter,
    PythonAstAdapter,
    SecretsAdapter,
    SemgrepAdapter,
    ToolExecutionResult,
)
from scaudit.config import AppConfig
from scaudit.core.ingest import IngestResult
from scaudit.core.inventory import build_inventory
from scaudit.enrich.enricher import enrich_findings
from scaudit.normalize.dedup import deduplicate_findings
from scaudit.normalize.mappers import map_raw_findings
from scaudit.normalize.schema import ScanResult, ToolRunRecord, ToolStatus
from scaudit.scoring.scorer import score_scan
from scaudit.storage.repository import ScanRepository

logger = logging.getLogger("scaudit.pipeline")

ProgressCallback = Callable[[dict], None]


@dataclass(slots=True)
class ScanOptions:
    """Configuration options controlling one scan execution."""

    tools: list[str] | None = None
    offline: bool = False
    timeout_s: int | None = None
    progress_callback: ProgressCallback | None = None


def build_default_adapters() -> list[AnalyzerAdapter]:
    """Instantiate all built-in analyzer adapters in canonical display order."""
    return [
        BanditAdapter(),
        SemgrepAdapter(),
        SecretsAdapter(),
        DepsAdapter(),
        PythonAstAdapter(),
    ]


def _emit(cb: ProgressCallback | None, event: dict) -> None:
    if cb is None:
        return
    try:
        cb(event)
    except Exception:
        logger.debug("Ignoring progress callback failure", exc_info=True)


def run_scan_pipeline(
    ingest: IngestResult,
    *,
    repo: ScanRepository | None = None,
    options: ScanOptions | None = None,
    config: AppConfig | None = None,
    adapters: list[AnalyzerAdapter] | None = None,
) -> ScanResult:
    """Run static inventory, parallel analyzers, normalization, enrichment, scoring, and storage."""
    opts = options or ScanOptions()
    cfg = config or AppConfig()
    timeout_s = opts.timeout_s or cfg.tool_timeout_seconds
    t_start = time.perf_counter()

    _emit(opts.progress_callback, {"event": "started", "project": ingest.project_name})

    inventory = build_inventory(ingest.scan_root, cfg.ingest)
    all_skipped = [*ingest.rejected_entries, *inventory.skipped_files]
    _emit(
        opts.progress_callback,
        {
            "event": "inventory_ready",
            "total_files": inventory.total_files,
            "total_loc": inventory.total_loc,
            "languages": inventory.languages,
            "skipped_count": len(all_skipped),
        },
    )

    available_adapters = adapters if adapters is not None else build_default_adapters()
    if opts.tools:
        selected_set = {name.strip().lower() for name in opts.tools if name.strip()}
        selected = [a for a in available_adapters if a.name.lower() in selected_set]
    else:
        selected = available_adapters

    tool_results: dict[str, ToolExecutionResult] = {}
    if selected:
        for adapter in selected:
            _emit(opts.progress_callback, {"event": "tool_started", "tool": adapter.name})

        with ThreadPoolExecutor(max_workers=min(5, len(selected))) as pool:
            future_map = {
                pool.submit(
                    adapter.run,
                    ingest.scan_root,
                    inventory,
                    timeout_s=timeout_s,
                    offline=opts.offline,
                    repo=repo,
                ): adapter
                for adapter in selected
            }
            for fut in as_completed(future_map):
                adapter = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    logger.exception("Analyzer %s crashed unexpectedly", adapter.name)
                    res = ToolExecutionResult(
                        tool_name=adapter.name,
                        status=ToolStatus.FAILED,
                        error_message=str(exc),
                    )
                tool_results[adapter.name] = res
                _emit(
                    opts.progress_callback,
                    {
                        "event": "tool_completed",
                        "tool": adapter.name,
                        "status": res.status.value,
                        "finding_count": len(res.findings),
                        "duration_ms": res.duration_ms,
                    },
                )

    ordered_results = [tool_results[a.name] for a in selected if a.name in tool_results]
    raw_findings = [rf for tr in ordered_results for rf in tr.findings]
    tool_runs = [
        ToolRunRecord(
            tool_name=tr.tool_name,
            status=tr.status,
            tool_version=tr.tool_version,
            duration_ms=tr.duration_ms,
            finding_count=len(tr.findings),
            error_message=tr.error_message,
        )
        for tr in ordered_results
    ]

    _emit(opts.progress_callback, {"event": "normalizing", "raw_count": len(raw_findings)})
    mapped = map_raw_findings(raw_findings)
    deduped = deduplicate_findings(mapped)
    enriched = enrich_findings(deduped)

    _emit(opts.progress_callback, {"event": "scoring", "finding_count": len(enriched)})
    breakdown, scored_files = score_scan(enriched, inventory.files, inventory.total_loc)

    elapsed_ms = int((time.perf_counter() - t_start) * 1000)
    scan_result = ScanResult(
        project_name=ingest.project_name,
        target_type=ingest.target_type,
        target_display=ingest.target_display,
        duration_ms=elapsed_ms,
        offline_mode=opts.offline,
        score_breakdown=breakdown,
        total_files=inventory.total_files,
        total_loc=inventory.total_loc,
        languages=inventory.languages,
        files=scored_files,
        skipped_files=all_skipped,
        tool_runs=tool_runs,
        findings=enriched,
    )

    if repo is not None:
        repo.save_scan(scan_result)

    _emit(
        opts.progress_callback,
        {
            "event": "completed",
            "scan_id": scan_result.scan_id,
            "grade": breakdown.grade,
            "score": breakdown.score,
            "finding_count": len(enriched),
        },
    )
    return scan_result
