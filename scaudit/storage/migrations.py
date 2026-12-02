"""Numbered SQLite schema migrations."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

MIGRATIONS: list[tuple[int, str, str]] = [
    (
        1,
        "initial_schema",
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            project_name TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_display TEXT NOT NULL,
            created_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            offline_mode INTEGER NOT NULL DEFAULT 0,
            grade TEXT NOT NULL,
            score REAL NOT NULL,
            score_breakdown_json TEXT NOT NULL,
            total_files INTEGER NOT NULL DEFAULT 0,
            total_loc INTEGER NOT NULL DEFAULT 0,
            languages_json TEXT NOT NULL,
            skipped_files_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tool_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            tool_name TEXT NOT NULL,
            status TEXT NOT NULL,
            tool_version TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            finding_count INTEGER NOT NULL DEFAULT 0,
            error_message TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            rel_path TEXT NOT NULL,
            language TEXT NOT NULL,
            loc INTEGER NOT NULL DEFAULT 0,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            risk_score REAL NOT NULL DEFAULT 0.0,
            finding_count INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            fingerprint TEXT NOT NULL,
            title TEXT NOT NULL,
            vuln_family TEXT NOT NULL,
            severity TEXT NOT NULL,
            severity_rank INTEGER NOT NULL,
            confidence TEXT NOT NULL,
            consensus_count INTEGER NOT NULL DEFAULT 1,
            detected_by_json TEXT NOT NULL,
            source_rule_ids_json TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            start_col INTEGER,
            end_col INTEGER,
            snippet_masked TEXT NOT NULL DEFAULT '',
            cwe_id TEXT NOT NULL DEFAULT '',
            cwe_name TEXT NOT NULL DEFAULT '',
            owasp_category TEXT NOT NULL DEFAULT '',
            owasp_2021_alias TEXT NOT NULL DEFAULT '',
            cvss_version TEXT NOT NULL DEFAULT '3.1',
            cvss_score REAL NOT NULL DEFAULT 0.0,
            cvss_vector TEXT NOT NULL DEFAULT '',
            cvss_justification TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            taint_trace_json TEXT NOT NULL DEFAULT '[]',
            enrichment_json TEXT NOT NULL DEFAULT '{}',
            triage_status TEXT NOT NULL DEFAULT 'open',
            triage_comment TEXT NOT NULL DEFAULT '',
            package_name TEXT NOT NULL DEFAULT '',
            package_version TEXT NOT NULL DEFAULT '',
            fixed_version TEXT NOT NULL DEFAULT '',
            advisory_id TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS triage_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
            fingerprint TEXT NOT NULL,
            status TEXT NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS osv_cache (
            cache_key TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            fetched_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_tool_runs_scan_id ON tool_runs(scan_id);
        CREATE INDEX IF NOT EXISTS idx_files_scan_id ON files(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(scan_id, severity_rank DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(scan_id, fingerprint);
        CREATE INDEX IF NOT EXISTS idx_triage_finding_id ON triage_decisions(finding_id);
        """,
    ),
]


def apply_migrations(conn: sqlite3.Connection) -> None:
    """Create schema_migrations table and execute any unapplied migrations in order."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )
    rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    applied = {int(row["version"]) for row in rows}
    now_iso = datetime.now(UTC).replace(microsecond=0).isoformat()

    for version, name, ddl in MIGRATIONS:
        if version in applied:
            continue
        conn.executescript(ddl)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            (version, name, now_iso),
        )
