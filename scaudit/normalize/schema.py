"""Canonical Pydantic schemas shared across analyzers, storage, CLI, reports, and web."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class Severity(StrEnum):
    """Canonical finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(StrEnum):
    """Normalized confidence level (elevated when 2+ tools agree)."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TriageStatus(StrEnum):
    """Analyst triage state for a finding."""

    OPEN = "open"
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class ToolStatus(StrEnum):
    """Execution outcome of an individual analyzer adapter."""

    SUCCESS = "success"
    SKIPPED = "skipped"
    FAILED = "failed"
    TIMEOUT = "timeout"


class TargetType(StrEnum):
    """Origin kind of an ingested scan target."""

    FILE = "file"
    FILES = "files"
    FOLDER = "folder"
    ARCHIVE = "archive"
    LOCAL_PATH = "local_path"
    GIT_REPO = "git_repo"


class SkippedFile(BaseModel):
    """Explicit record of a file excluded or rejected during inventory/ingest."""

    rel_path: str
    reason: str
    detail: str = ""


class FileEntry(BaseModel):
    """Inventory and risk summary for a single analyzed source file."""

    rel_path: str
    language: str
    loc: int = Field(default=0, ge=0)
    size_bytes: int = Field(default=0, ge=0)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    finding_count: int = Field(default=0, ge=0)


class TaintHop(BaseModel):
    """One intra-procedural step from untrusted source to dangerous sink."""

    line: int = Field(ge=1)
    symbol: str
    excerpt: str
    role: str = "propagation"


class CodeLocation(BaseModel):
    """Normalized source location with POSIX relative path and masked snippet."""

    rel_path: str
    start_line: int = Field(default=1, ge=1)
    end_line: int = Field(default=1, ge=1)
    start_col: int | None = None
    end_col: int | None = None
    snippet_masked: str = ""


class ToolRunRecord(BaseModel):
    """Execution metadata and timing for one analyzer run inside a scan."""

    tool_name: str
    status: ToolStatus
    tool_version: str = ""
    duration_ms: int = Field(default=0, ge=0)
    finding_count: int = Field(default=0, ge=0)
    error_message: str = ""


class FindingEnrichment(BaseModel):
    """Educational context and remediation guidance for a vulnerability class."""

    why_dangerous: str = ""
    remediation_steps: list[str] = Field(default_factory=list)
    insecure_example: str = ""
    secure_example: str = ""
    references: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Canonical normalized security finding across all analyzers."""

    id: str = Field(default_factory=lambda: f"fnd_{uuid.uuid4().hex[:12]}")
    fingerprint: str = ""
    title: str
    vuln_family: str = "general"
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    consensus_count: int = Field(default=1, ge=1)
    detected_by: list[str] = Field(default_factory=list)
    source_rule_ids: list[str] = Field(default_factory=list)
    location: CodeLocation
    cwe_id: str = ""
    cwe_name: str = ""
    owasp_category: str = ""
    owasp_2021_alias: str = ""
    cvss_version: str = "3.1"
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)
    cvss_vector: str = ""
    cvss_justification: str = ""
    description: str = ""
    taint_trace: list[TaintHop] = Field(default_factory=list)
    enrichment: FindingEnrichment = Field(default_factory=FindingEnrichment)
    triage_status: TriageStatus = TriageStatus.OPEN
    triage_comment: str = ""
    package_name: str = ""
    package_version: str = ""
    fixed_version: str = ""
    advisory_id: str = ""


class ScoreBreakdown(BaseModel):
    """Transparent calculation breakdown behind the A-F security grade."""

    score: float = Field(default=100.0, ge=0.0, le=100.0)
    grade: str = "A"
    kloc: float = Field(default=0.0, ge=0.0)
    active_weighted_points: float = Field(default=0.0, ge=0.0)
    penalty: float = Field(default=0.0, ge=0.0)
    caps_applied: list[str] = Field(default_factory=list)
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
    )


class ScanResult(BaseModel):
    """Full persisted audit snapshot for one project scan."""

    scan_id: str = Field(default_factory=lambda: f"scn_{uuid.uuid4().hex[:12]}")
    project_name: str
    target_type: TargetType
    target_display: str
    created_at: str = Field(default_factory=utc_now_iso)
    duration_ms: int = Field(default=0, ge=0)
    offline_mode: bool = False
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    total_files: int = Field(default=0, ge=0)
    total_loc: int = Field(default=0, ge=0)
    languages: dict[str, int] = Field(default_factory=dict)
    files: list[FileEntry] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    tool_runs: list[ToolRunRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class ScanComparison(BaseModel):
    """Drift comparison between two scans of a project."""

    scan_a_id: str
    scan_b_id: str
    score_delta: float
    grade_a: str
    grade_b: str
    new_findings: list[Finding] = Field(default_factory=list)
    fixed_findings: list[Finding] = Field(default_factory=list)
    unchanged_findings: list[Finding] = Field(default_factory=list)
