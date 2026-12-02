"""Repository operations for persisting and querying scans, findings, triage, and OSV cache."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import UTC, datetime

from scaudit.normalize.redact import redact_text
from scaudit.normalize.schema import (
    CodeLocation,
    Confidence,
    FileEntry,
    Finding,
    FindingEnrichment,
    ScanComparison,
    ScanResult,
    ScoreBreakdown,
    Severity,
    SkippedFile,
    TaintHop,
    TargetType,
    ToolRunRecord,
    ToolStatus,
    TriageStatus,
    utc_now_iso,
)
from scaudit.storage.db import Database

_SORT_ALLOWLIST: dict[str, str] = {
    "severity": "severity_rank DESC, cvss_score DESC, rel_path ASC, start_line ASC",
    "file": "rel_path ASC, start_line ASC, severity_rank DESC",
    "cwe": "cwe_id ASC, severity_rank DESC, rel_path ASC",
    "cvss": "cvss_score DESC, severity_rank DESC, rel_path ASC",
    "consensus": "consensus_count DESC, severity_rank DESC, rel_path ASC",
}


class ScanRepository:
    """Typed CRUD and query interface over the local SQLite database."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def save_scan(self, scan: ScanResult) -> str:
        """Persist a full scan atomically, masking any sensitive strings before storage."""
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, project_name, target_type, target_display, created_at,
                    duration_ms, offline_mode, grade, score, score_breakdown_json,
                    total_files, total_loc, languages_json, skipped_files_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.project_name,
                    scan.target_type.value,
                    redact_text(scan.target_display),
                    scan.created_at,
                    scan.duration_ms,
                    int(scan.offline_mode),
                    scan.score_breakdown.grade,
                    scan.score_breakdown.score,
                    scan.score_breakdown.model_dump_json(),
                    scan.total_files,
                    scan.total_loc,
                    json.dumps(scan.languages),
                    json.dumps([sf.model_dump() for sf in scan.skipped_files]),
                ),
            )

            if scan.tool_runs:
                conn.executemany(
                    """
                    INSERT INTO tool_runs (
                        scan_id, tool_name, status, tool_version, duration_ms,
                        finding_count, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            scan.scan_id,
                            tr.tool_name,
                            tr.status.value,
                            tr.tool_version,
                            tr.duration_ms,
                            tr.finding_count,
                            redact_text(tr.error_message),
                        )
                        for tr in scan.tool_runs
                    ],
                )

            if scan.files:
                conn.executemany(
                    """
                    INSERT INTO files (
                        scan_id, rel_path, language, loc, size_bytes, risk_score, finding_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            scan.scan_id,
                            fe.rel_path,
                            fe.language,
                            fe.loc,
                            fe.size_bytes,
                            fe.risk_score,
                            fe.finding_count,
                        )
                        for fe in scan.files
                    ],
                )

            if scan.findings:
                conn.executemany(
                    """
                    INSERT INTO findings (
                        id, scan_id, fingerprint, title, vuln_family, severity,
                        severity_rank, confidence, consensus_count, detected_by_json,
                        source_rule_ids_json, rel_path, start_line, end_line,
                        start_col, end_col, snippet_masked, cwe_id, cwe_name,
                        owasp_category, owasp_2021_alias, cvss_version, cvss_score,
                        cvss_vector, cvss_justification, description, taint_trace_json,
                        enrichment_json, triage_status, triage_comment, package_name,
                        package_version, fixed_version, advisory_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        self._finding_insert_tuple(scan.scan_id, finding)
                        for finding in scan.findings
                    ],
                )

        return scan.scan_id

    @staticmethod
    def _finding_insert_tuple(scan_id: str, f: Finding) -> tuple:
        # Defense-in-depth redaction right at the persistence boundary.
        masked_snippet = redact_text(f.location.snippet_masked)
        masked_description = redact_text(f.description)
        masked_trace = [
            TaintHop(
                line=hop.line,
                symbol=hop.symbol,
                excerpt=redact_text(hop.excerpt),
                role=hop.role,
            ).model_dump()
            for hop in f.taint_trace
        ]
        return (
            f.id,
            scan_id,
            f.fingerprint,
            f.title,
            f.vuln_family,
            f.severity.value,
            f.severity.rank,
            f.confidence.value,
            f.consensus_count,
            json.dumps(f.detected_by),
            json.dumps(f.source_rule_ids),
            f.location.rel_path,
            f.location.start_line,
            f.location.end_line,
            f.location.start_col,
            f.location.end_col,
            masked_snippet,
            f.cwe_id,
            f.cwe_name,
            f.owasp_category,
            f.owasp_2021_alias,
            f.cvss_version,
            f.cvss_score,
            f.cvss_vector,
            f.cvss_justification,
            masked_description,
            json.dumps(masked_trace),
            f.enrichment.model_dump_json(),
            f.triage_status.value,
            redact_text(f.triage_comment),
            f.package_name,
            f.package_version,
            f.fixed_version,
            f.advisory_id,
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        taint_raw = json.loads(row["taint_trace_json"] or "[]")
        enrichment_raw = json.loads(row["enrichment_json"] or "{}")
        return Finding(
            id=row["id"],
            fingerprint=row["fingerprint"],
            title=row["title"],
            vuln_family=row["vuln_family"],
            severity=Severity(row["severity"]),
            confidence=Confidence(row["confidence"]),
            consensus_count=row["consensus_count"],
            detected_by=json.loads(row["detected_by_json"] or "[]"),
            source_rule_ids=json.loads(row["source_rule_ids_json"] or "[]"),
            location=CodeLocation(
                rel_path=row["rel_path"],
                start_line=row["start_line"],
                end_line=row["end_line"],
                start_col=row["start_col"],
                end_col=row["end_col"],
                snippet_masked=row["snippet_masked"],
            ),
            cwe_id=row["cwe_id"],
            cwe_name=row["cwe_name"],
            owasp_category=row["owasp_category"],
            owasp_2021_alias=row["owasp_2021_alias"],
            cvss_version=row["cvss_version"],
            cvss_score=row["cvss_score"],
            cvss_vector=row["cvss_vector"],
            cvss_justification=row["cvss_justification"],
            description=row["description"],
            taint_trace=[TaintHop(**item) for item in taint_raw],
            enrichment=FindingEnrichment(**enrichment_raw),
            triage_status=TriageStatus(row["triage_status"]),
            triage_comment=row["triage_comment"],
            package_name=row["package_name"],
            package_version=row["package_version"],
            fixed_version=row["fixed_version"],
            advisory_id=row["advisory_id"],
        )

    def get_scan(self, scan_id: str) -> ScanResult | None:
        """Load a complete ScanResult including files, tool runs, and findings."""
        with self.db.connect() as conn:
            scan_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan_row is None:
                return None

            tool_rows = conn.execute(
                "SELECT * FROM tool_runs WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
            file_rows = conn.execute(
                "SELECT * FROM files WHERE scan_id = ? ORDER BY risk_score DESC, rel_path ASC",
                (scan_id,),
            ).fetchall()
            finding_rows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? "
                "ORDER BY severity_rank DESC, cvss_score DESC, rel_path ASC, start_line ASC",
                (scan_id,),
            ).fetchall()

        return ScanResult(
            scan_id=scan_row["id"],
            project_name=scan_row["project_name"],
            target_type=TargetType(scan_row["target_type"]),
            target_display=scan_row["target_display"],
            created_at=scan_row["created_at"],
            duration_ms=scan_row["duration_ms"],
            offline_mode=bool(scan_row["offline_mode"]),
            score_breakdown=ScoreBreakdown.model_validate_json(scan_row["score_breakdown_json"]),
            total_files=scan_row["total_files"],
            total_loc=scan_row["total_loc"],
            languages=json.loads(scan_row["languages_json"] or "{}"),
            files=[
                FileEntry(
                    rel_path=r["rel_path"],
                    language=r["language"],
                    loc=r["loc"],
                    size_bytes=r["size_bytes"],
                    risk_score=r["risk_score"],
                    finding_count=r["finding_count"],
                )
                for r in file_rows
            ],
            skipped_files=[
                SkippedFile(**item)
                for item in json.loads(scan_row["skipped_files_json"] or "[]")
            ],
            tool_runs=[
                ToolRunRecord(
                    tool_name=r["tool_name"],
                    status=ToolStatus(r["status"]),
                    tool_version=r["tool_version"],
                    duration_ms=r["duration_ms"],
                    finding_count=r["finding_count"],
                    error_message=r["error_message"],
                )
                for r in tool_rows
            ],
            findings=[self._row_to_finding(r) for r in finding_rows],
        )

    def list_scans(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """Return recent scan summary metadata ordered newest-first."""
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.project_name, s.target_type, s.target_display,
                       s.created_at, s.duration_ms, s.offline_mode, s.grade,
                       s.score, s.score_breakdown_json, s.total_files, s.total_loc,
                       COUNT(f.id) AS total_findings
                FROM scans s
                LEFT JOIN findings f ON f.scan_id = s.id
                GROUP BY s.id
                ORDER BY s.created_at DESC, s.rowid DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()

        results = []
        for r in rows:
            breakdown = json.loads(r["score_breakdown_json"] or "{}")
            results.append(
                {
                    "scan_id": r["id"],
                    "project_name": r["project_name"],
                    "target_type": r["target_type"],
                    "target_display": r["target_display"],
                    "created_at": r["created_at"],
                    "duration_ms": r["duration_ms"],
                    "offline_mode": bool(r["offline_mode"]),
                    "grade": r["grade"],
                    "score": r["score"],
                    "severity_counts": breakdown.get("severity_counts", {}),
                    "total_files": r["total_files"],
                    "total_loc": r["total_loc"],
                    "total_findings": r["total_findings"],
                }
            )
        return results

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and all cascaded findings/files/triage rows."""
        with self.db.connect() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cursor.rowcount > 0

    def get_finding(self, finding_id: str) -> tuple[str, Finding] | None:
        """Fetch one finding by ID along with its owning scan_id."""
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if row is None:
                return None
            return row["scan_id"], self._row_to_finding(row)

    def query_findings(
        self,
        scan_id: str,
        *,
        severity: str | None = None,
        cwe_id: str | None = None,
        owasp_category: str | None = None,
        tool: str | None = None,
        rel_path: str | None = None,
        triage_status: str | None = None,
        search: str | None = None,
        sort_by: str = "severity",
    ) -> list[Finding]:
        """Filter and sort findings for a scan using parameterized SQL."""
        clauses = ["scan_id = ?"]
        params: list[object] = [scan_id]

        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if cwe_id:
            clauses.append("cwe_id = ?")
            params.append(cwe_id.upper())
        if owasp_category:
            clauses.append("owasp_category LIKE ?")
            params.append(f"{owasp_category}%")
        if rel_path:
            clauses.append("rel_path = ?")
            params.append(rel_path)
        if triage_status:
            clauses.append("triage_status = ?")
            params.append(triage_status.lower())
        if search:
            clauses.append(
                "(title LIKE ? OR description LIKE ? OR rel_path LIKE ? OR cwe_id LIKE ?)"
            )
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern, pattern])

        order_sql = _SORT_ALLOWLIST.get(sort_by, _SORT_ALLOWLIST["severity"])
        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY {order_sql}"  # noqa: S608

        with self.db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        findings = [self._row_to_finding(r) for r in rows]
        if tool:
            target_tool = tool.lower()
            findings = [f for f in findings if target_tool in {t.lower() for t in f.detected_by}]
        return findings

    def set_triage(
        self,
        finding_id: str,
        status: TriageStatus,
        comment: str = "",
    ) -> bool:
        """Update triage state for one finding and record an audit trail entry."""
        return self.bulk_triage([finding_id], status, comment) > 0

    def bulk_triage(
        self,
        finding_ids: list[str],
        status: TriageStatus,
        comment: str = "",
    ) -> int:
        """Update triage state for multiple findings atomically."""
        finding_ids = list(dict.fromkeys(finding_ids))
        if not finding_ids:
            return 0
        now_iso = utc_now_iso()
        safe_comment = redact_text(comment)
        updated = 0

        with self.db.connect() as conn:
            placeholders = ",".join("?" for _ in finding_ids)
            rows = conn.execute(
                f"SELECT id, scan_id, fingerprint FROM findings WHERE id IN ({placeholders})",  # noqa: S608
                finding_ids,
            ).fetchall()
            if not rows:
                return 0

            conn.execute(
                f"UPDATE findings SET triage_status = ?, triage_comment = ? WHERE id IN ({placeholders})",  # noqa: S608
                [status.value, safe_comment, *finding_ids],
            )
            conn.executemany(
                """
                INSERT INTO triage_decisions (
                    scan_id, finding_id, fingerprint, status, comment, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (r["scan_id"], r["id"], r["fingerprint"], status.value, safe_comment, now_iso)
                    for r in rows
                ],
            )
            updated = len(rows)
        return updated

    def compare_scans(self, scan_a_id: str, scan_b_id: str) -> ScanComparison | None:
        """Compare baseline scan A against newer scan B by finding fingerprint."""
        scan_a = self.get_scan(scan_a_id)
        scan_b = self.get_scan(scan_b_id)
        if scan_a is None or scan_b is None:
            return None

        counts_a = Counter(f.fingerprint or f.id for f in scan_a.findings)
        counts_b = Counter(f.fingerprint or f.id for f in scan_b.findings)

        remaining_a = counts_a.copy()
        new_findings: list[Finding] = []
        unchanged_findings: list[Finding] = []
        for f in scan_b.findings:
            key = f.fingerprint or f.id
            if remaining_a[key] > 0:
                remaining_a[key] -= 1
                unchanged_findings.append(f)
            else:
                new_findings.append(f)

        remaining_b = counts_b.copy()
        fixed_findings: list[Finding] = []
        for f in scan_a.findings:
            key = f.fingerprint or f.id
            if remaining_b[key] > 0:
                remaining_b[key] -= 1
            else:
                fixed_findings.append(f)

        return ScanComparison(
            scan_a_id=scan_a.scan_id,
            scan_b_id=scan_b.scan_id,
            score_delta=round(scan_b.score_breakdown.score - scan_a.score_breakdown.score, 2),
            grade_a=scan_a.score_breakdown.grade,
            grade_b=scan_b.score_breakdown.grade,
            new_findings=new_findings,
            fixed_findings=fixed_findings,
            unchanged_findings=unchanged_findings,
        )

    def get_osv_cache(self, cache_key: str, max_age_seconds: int) -> dict | None:
        """Retrieve a cached OSV payload if within TTL."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT payload_json, fetched_at FROM osv_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
        if row is None:
            return None
        try:
            fetched_dt = datetime.fromisoformat(row["fetched_at"])
        except ValueError:
            return None
        age = (datetime.now(UTC) - fetched_dt).total_seconds()
        if age > max_age_seconds:
            return None
        return json.loads(row["payload_json"])

    def set_osv_cache(self, cache_key: str, payload: dict) -> None:
        """Upsert an OSV vulnerability JSON entry."""
        now_iso = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO osv_cache (cache_key, payload_json, fetched_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    fetched_at = excluded.fetched_at
                """,
                (cache_key, json.dumps(payload), now_iso),
            )
