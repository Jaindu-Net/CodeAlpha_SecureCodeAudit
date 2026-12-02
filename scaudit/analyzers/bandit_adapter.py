"""Bandit Python security linter adapter with isolated config and UTF-8 safety."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

from scaudit.analyzers.base import (
    RawFinding,
    ToolExecutionResult,
    normalize_rel_path,
    read_snippet_context,
    run_tool_subprocess,
)
from scaudit.config import IGNORED_DIR_NAMES
from scaudit.core.inventory import InventoryResult
from scaudit.normalize.redact import redact_text
from scaudit.normalize.schema import Confidence, Severity, ToolStatus
from scaudit.storage.repository import ScanRepository

_BANDIT_SEVERITY: dict[str, Severity] = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

_BANDIT_CONFIDENCE: dict[str, Confidence] = {
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
}

_BANDIT_FAMILY_BY_ID: dict[str, str] = {
    "B101": "assert-used",
    "B102": "code-injection",
    "B103": "insecure-permissions",
    "B104": "hardcoded-bind-all",
    "B105": "hardcoded-secret",
    "B106": "hardcoded-secret",
    "B107": "hardcoded-secret",
    "B108": "insecure-temp-file",
    "B110": "except-pass",
    "B112": "except-continue",
    "B201": "debug-enabled",
    "B202": "tarfile-traversal",
    "B301": "insecure-deserialization",
    "B302": "insecure-deserialization",
    "B303": "weak-crypto",
    "B304": "weak-crypto",
    "B305": "weak-crypto",
    "B306": "insecure-temp-file",
    "B307": "code-injection",
    "B308": "xss",
    "B310": "ssrf",
    "B311": "weak-randomness",
    "B313": "xxe",
    "B314": "xxe",
    "B315": "xxe",
    "B316": "xxe",
    "B317": "xxe",
    "B318": "xxe",
    "B319": "xxe",
    "B320": "xxe",
    "B321": "insecure-protocol",
    "B323": "tls-verification-disabled",
    "B324": "weak-crypto",
    "B401": "insecure-protocol",
    "B402": "insecure-protocol",
    "B403": "insecure-deserialization",
    "B404": "command-injection",
    "B405": "xxe",
    "B406": "xxe",
    "B407": "xxe",
    "B408": "xxe",
    "B409": "xxe",
    "B410": "xxe",
    "B411": "xxe",
    "B412": "insecure-protocol",
    "B413": "weak-crypto",
    "B501": "tls-verification-disabled",
    "B502": "weak-crypto",
    "B503": "weak-crypto",
    "B504": "weak-crypto",
    "B505": "weak-crypto",
    "B506": "insecure-deserialization",
    "B507": "tls-verification-disabled",
    "B508": "insecure-protocol",
    "B509": "weak-crypto",
    "B601": "command-injection",
    "B602": "command-injection",
    "B603": "command-injection",
    "B604": "command-injection",
    "B605": "command-injection",
    "B606": "command-injection",
    "B607": "command-injection",
    "B608": "sql-injection",
    "B609": "command-injection",
    "B610": "sql-injection",
    "B611": "sql-injection",
    "B612": "command-injection",
    "B701": "xss",
    "B702": "xss",
    "B703": "xss",
}


class BanditAdapter:
    """Adapter executing Bandit on Python targets without trusting target configs."""

    name = "bandit"
    supports_offline = True

    def check_available(self) -> tuple[bool, str, str]:
        outcome = run_tool_subprocess(
            [sys.executable, "-m", "bandit", "--version"],
            cwd=Path.cwd(),
            timeout_s=15,
        )
        if outcome.returncode == 0:
            first_line = (outcome.stdout or outcome.stderr).strip().splitlines()[0]
            return True, first_line, ""
        return (
            False,
            "",
            "Install Bandit in active venv: python -m pip install bandit",
        )

    def run(
        self,
        scan_root: Path,
        inventory: InventoryResult,
        *,
        timeout_s: int,
        offline: bool,
        repo: ScanRepository | None = None,
    ) -> ToolExecutionResult:
        del offline, repo
        t0 = time.perf_counter()

        has_python = any(f.language == "Python" for f in inventory.files)
        if not has_python:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No Python files in scan inventory.",
            )

        _, version_str, _ = self.check_available()
        exclude_csv = ",".join(sorted(IGNORED_DIR_NAMES))

        with tempfile.TemporaryDirectory(prefix="scaudit_bandit_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            # Explicit empty INI overrides any untrusted .bandit inside scanned target.
            controlled_ini = tmp_path / "bandit.ini"
            controlled_ini.write_text("[bandit]\n", encoding="utf-8")
            out_json = tmp_path / "bandit_out.json"

            cmd = [
                sys.executable,
                "-m",
                "bandit",
                "-r",
                ".",
                "-f",
                "json",
                "-o",
                str(out_json),
                "--ini",
                str(controlled_ini),
                "-x",
                exclude_csv,
                "-q",
            ]
            outcome = run_tool_subprocess(cmd, cwd=scan_root, timeout_s=timeout_s)
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

            if outcome.timed_out:
                return ToolExecutionResult(
                    tool_name=self.name,
                    status=ToolStatus.TIMEOUT,
                    tool_version=version_str,
                    duration_ms=elapsed_ms,
                    error_message=outcome.stderr,
                )

            # Bandit returns 0 (clean) or 1 (findings detected); >=2 indicates error.
            if outcome.returncode not in (0, 1) or not out_json.exists():
                return ToolExecutionResult(
                    tool_name=self.name,
                    status=ToolStatus.FAILED,
                    tool_version=version_str,
                    duration_ms=elapsed_ms,
                    error_message=(outcome.stderr or outcome.stdout or f"Exit code {outcome.returncode}").strip(),
                )

            try:
                payload = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                return ToolExecutionResult(
                    tool_name=self.name,
                    status=ToolStatus.FAILED,
                    tool_version=version_str,
                    duration_ms=elapsed_ms,
                    error_message=f"Failed to parse Bandit JSON output: {exc}",
                )

        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            test_id = str(item.get("test_id", "B000"))
            rel_path = normalize_rel_path(scan_root, str(item.get("filename", "")))
            # Skip B101 (assert_used) inside test suites where assert statements are standard.
            if test_id == "B101" and (
                rel_path.startswith("tests/")
                or "/tests/" in rel_path
                or Path(rel_path).name.startswith("test_")
            ):
                continue
            start_line = max(1, int(item.get("line_number") or 1))
            line_range = item.get("line_range") or [start_line]
            end_line = max(start_line, int(max(line_range)))
            cwe_meta = item.get("issue_cwe") or {}
            cwe_num = cwe_meta.get("id")
            cwe_id = f"CWE-{cwe_num}" if cwe_num else ""
            if test_id == "B201":
                cwe_id = "CWE-489"  # More specific than Bandit's generic CWE-94 for Flask debug=True

            snippet = read_snippet_context(scan_root, rel_path, start_line, end_line)
            if not snippet:
                snippet = str(item.get("code", ""))

            vuln_family = _BANDIT_FAMILY_BY_ID.get(test_id, "python-security")
            issue_text = str(item.get("issue_text", "Bandit security issue"))
            title = f"{item.get('test_name', test_id).replace('_', ' ').title()}"
            severity = _BANDIT_SEVERITY.get(str(item.get("issue_severity", "MEDIUM")).upper(), Severity.MEDIUM)
            # B101 assert_used & B404 subprocess import-only are informational noise unless contextualized.
            if test_id in {"B101", "B404"} and severity == Severity.LOW:
                severity = Severity.INFO

            findings.append(
                RawFinding(
                    tool_name=self.name,
                    rule_id=test_id,
                    title=title,
                    vuln_family=vuln_family,
                    severity=severity,
                    confidence=_BANDIT_CONFIDENCE.get(
                        str(item.get("issue_confidence", "MEDIUM")).upper(),
                        Confidence.MEDIUM,
                    ),
                    rel_path=rel_path,
                    start_line=start_line,
                    end_line=end_line,
                    start_col=item.get("col_offset"),
                    end_col=item.get("end_col_offset"),
                    snippet_masked=redact_text(snippet),
                    cwe_id=cwe_id,
                    description=redact_text(issue_text),
                )
            )

        return ToolExecutionResult(
            tool_name=self.name,
            status=ToolStatus.SUCCESS,
            tool_version=version_str,
            duration_ms=elapsed_ms,
            findings=findings,
        )
