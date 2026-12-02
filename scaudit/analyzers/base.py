"""Base contracts and safe subprocess runner for static analyzer adapters."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, Field

from scaudit.core.inventory import InventoryResult
from scaudit.normalize.schema import Confidence, Severity, TaintHop, ToolStatus
from scaudit.storage.repository import ScanRepository


class RawFinding(BaseModel):
    """Unmerged finding returned by an individual analyzer adapter."""

    tool_name: str
    rule_id: str
    title: str
    vuln_family: str
    severity: Severity
    confidence: Confidence
    rel_path: str
    start_line: int = 1
    end_line: int = 1
    start_col: int | None = None
    end_col: int | None = None
    snippet_masked: str = ""
    cwe_id: str = ""
    owasp_hint: str = ""
    cvss_version: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    description: str = ""
    taint_trace: list[TaintHop] = Field(default_factory=list)
    package_name: str = ""
    package_version: str = ""
    fixed_version: str = ""
    advisory_id: str = ""


class ToolExecutionResult(BaseModel):
    """Structured result emitted by one analyzer execution."""

    tool_name: str
    status: ToolStatus
    tool_version: str = ""
    duration_ms: int = 0
    findings: list[RawFinding] = Field(default_factory=list)
    error_message: str = ""


@dataclass(frozen=True, slots=True)
class SubprocessOutcome:
    """Captured output of a bounded non-shell subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class AnalyzerAdapter(Protocol):
    """Protocol implemented by every static analyzer plugin."""

    name: str
    supports_offline: bool

    def check_available(self) -> tuple[bool, str, str]:
        """Return `(is_available, version_string, windows_fix_hint)`."""
        ...

    def run(
        self,
        scan_root: Path,
        inventory: InventoryResult,
        *,
        timeout_s: int,
        offline: bool,
        repo: ScanRepository | None = None,
    ) -> ToolExecutionResult:
        """Run static analysis and return raw findings without executing target code."""
        ...


def build_safe_subprocess_env() -> dict[str, str]:
    """Return a clean UTF-8 environment safe for Python/Semgrep tools on Windows."""
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["SEMGREP_SEND_METRICS"] = "off"
    env["NO_COLOR"] = "1"
    return env


def run_tool_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_s: int,
) -> SubprocessOutcome:
    """Execute a tool strictly with argument list (`shell=False`) and timeout."""
    try:
        completed = subprocess.run(  # noqa: S603
            cmd,
            cwd=str(cwd),
            env=build_safe_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            shell=False,  # noqa: S603
            check=False,
        )
        return SubprocessOutcome(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return SubprocessOutcome(
            returncode=-1,
            stdout=stdout,
            stderr=f"Timed out after {timeout_s}s. {stderr}".strip(),
            timed_out=True,
        )


def read_snippet_context(
    scan_root: Path,
    rel_path: str,
    start_line: int,
    end_line: int,
    context_lines: int = 2,
) -> str:
    """Read bounded source lines around a finding safely without executing anything."""
    target = (scan_root / rel_path).resolve()
    root_resolved = scan_root.resolve()
    if not target.is_relative_to(root_resolved) or not target.is_file():
        return ""
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    lo = max(1, start_line - context_lines)
    hi = min(len(lines), max(start_line, end_line) + context_lines)
    return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))


def normalize_rel_path(scan_root: Path, raw_file_path: str) -> str:
    """Normalize tool-emitted Windows/POSIX paths into POSIX paths relative to scan_root."""
    root_resolved = scan_root.resolve()
    candidate = Path(raw_file_path)
    if not candidate.is_absolute():
        candidate = (root_resolved / candidate)
    try:
        rel = candidate.resolve().relative_to(root_resolved)
        return rel.as_posix()
    except ValueError:
        return raw_file_path.replace("\\", "/").lstrip("./")
