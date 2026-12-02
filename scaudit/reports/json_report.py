"""Canonical JSON report exporter."""

from __future__ import annotations

from scaudit.normalize.schema import ScanResult


def render_json_report(scan: ScanResult) -> str:
    """Serialize a ScanResult to formatted JSON."""
    return scan.model_dump_json(indent=2)
