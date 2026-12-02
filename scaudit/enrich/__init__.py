"""Enrichment catalogs: OWASP Top 10:2025, 2025 CWE Top 25, CVSS scoring, and remediation KB."""

from __future__ import annotations

from scaudit.enrich.enricher import enrich_finding, enrich_findings

__all__ = ["enrich_finding", "enrich_findings"]
