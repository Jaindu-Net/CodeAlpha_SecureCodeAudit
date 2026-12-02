"""Semgrep / Opengrep multi-language SAST adapter using pinned offline local rules."""

from __future__ import annotations

import json
import shutil
import sys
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

_SEMGREP_SEVERITY: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}


def default_rules_dir() -> Path:
    """Locate bundled rules/ directory adjacent to the package root."""
    return Path(__file__).resolve().parents[2] / "rules"


def _resolve_semgrep_binary() -> tuple[str, str] | None:
    """Resolve semgrep (or opengrep fallback) binary path cleanly on Windows/POSIX."""
    scripts_dir = Path(sys.executable).parent
    for candidate_name in ("semgrep.exe", "semgrep", "opengrep.exe", "opengrep"):
        local_bin = scripts_dir / candidate_name
        if local_bin.is_file():
            engine = "opengrep" if "opengrep" in candidate_name else "semgrep"
            return str(local_bin), engine
    for global_name in ("semgrep", "opengrep"):
        found = shutil.which(global_name)
        if found:
            engine = "opengrep" if "opengrep" in global_name else "semgrep"
            return found, engine
    return None


def _infer_vuln_family(rule_id: str, cwe_id: str, meta: dict) -> str:
    explicit = meta.get("vuln_family")
    if isinstance(explicit, str) and explicit:
        return explicit

    lowered = rule_id.lower()
    if "sql" in lowered or cwe_id == "CWE-89":
        return "sql-injection"
    if "command" in lowered or "subprocess" in lowered or "shell" in lowered or cwe_id == "CWE-78":
        return "command-injection"
    if "xss" in lowered or "innerhtml" in lowered or "markup" in lowered or cwe_id == "CWE-79":
        return "xss"
    if "pickle" in lowered or "yaml" in lowered or "deserial" in lowered or cwe_id == "CWE-502":
        return "insecure-deserialization"
    if "eval" in lowered or "exec" in lowered or "code-inject" in lowered or cwe_id in ("CWE-94", "CWE-95"):
        return "code-injection"
    if "path-traversal" in lowered or cwe_id == "CWE-22":
        return "path-traversal"
    if "ssrf" in lowered or cwe_id == "CWE-918":
        return "ssrf"
    if "xxe" in lowered or cwe_id == "CWE-611":
        return "xxe"
    if "md5" in lowered or "sha1" in lowered or "crypto" in lowered or cwe_id in ("CWE-327", "CWE-328"):
        return "weak-crypto"
    if "tls" in lowered or "ssl" in lowered or "verify" in lowered or cwe_id == "CWE-295":
        return "tls-verification-disabled"
    if "secret" in lowered or "password" in lowered or cwe_id == "CWE-798":
        return "hardcoded-secret"
    if "debug" in lowered or cwe_id in ("CWE-215", "CWE-489"):
        return "debug-enabled"
    if "dockerfile" in lowered or "compose" in lowered or "cors" in lowered or cwe_id == "CWE-250":
        return "security-misconfiguration"
    if "buffer" in lowered or "strcpy" in lowered or "gets" in lowered or cwe_id in ("CWE-120", "CWE-242", "CWE-787"):
        return "memory-safety"
    return "sast-pattern"


def _extract_cwe(meta: dict) -> str:
    raw = meta.get("cwe")
    if isinstance(raw, list) and raw:
        raw = raw[0]
    if isinstance(raw, str):
        prefix = raw.split(":", 1)[0].strip().upper()
        if prefix.startswith("CWE-"):
            return prefix
    return ""


class SemgrepAdapter:
    """Adapter running Semgrep (or Opengrep) with strictly local/pinned YAML rules."""

    name = "semgrep"
    supports_offline = True

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or default_rules_dir()

    def check_available(self) -> tuple[bool, str, str]:
        resolved = _resolve_semgrep_binary()
        if resolved is None:
            return (
                False,
                "",
                "Install Semgrep (`pip install semgrep`) or place `opengrep.exe` on PATH.",
            )
        exe_path, engine = resolved
        try:
            outcome = run_tool_subprocess([exe_path, "--version"], cwd=Path.cwd(), timeout_s=20)
        except OSError as exc:
            return (
                False,
                "",
                f"{engine} binary blocked on Windows ({exc}). Check Smart App Control or use WSL/Opengrep.",
            )
        if outcome.returncode == 0:
            ver = outcome.stdout.strip().splitlines()[0] if outcome.stdout.strip() else "installed"
            return True, f"{engine} {ver}", ""
        return (
            False,
            "",
            f"{engine} failed `--version`: {(outcome.stderr or outcome.stdout).strip()}",
        )

    def _collect_rule_configs(self) -> list[Path]:
        """Collect YAML rule files from SecureCodeAudit's own rules/ tree only."""
        if not self.rules_dir.exists():
            return []
        configs: list[Path] = []
        for pattern in ("*.yaml", "*.yml"):
            configs.extend(sorted(self.rules_dir.glob(pattern)))
        cache_dir = self.rules_dir / "cache"
        if cache_dir.exists():
            for pattern in ("*.yaml", "*.yml"):
                configs.extend(sorted(cache_dir.glob(pattern)))
        return configs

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

        resolved = _resolve_semgrep_binary()
        if resolved is None:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.FAILED,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="Semgrep/Opengrep executable not found.",
            )
        exe_path, _ = resolved
        _, version_str, _ = self.check_available()

        configs = self._collect_rule_configs()
        if not configs:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message=f"No local Semgrep YAML rules found in {self.rules_dir}.",
            )

        if not inventory.files:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No supported source files in scan inventory.",
            )

        cmd = [
            exe_path,
            "scan",
            "--json",
            "--no-git-ignore",
            "--disable-version-check",
            "--metrics=off",
            "--quiet",
        ]
        for cfg in configs:
            cmd.extend(["--config", str(cfg)])
        for excl in sorted(IGNORED_DIR_NAMES):
            cmd.extend(["--exclude", excl])

        # Pass explicit inventory paths when reasonable to prevent untrusted .semgrepignore tampering.
        if len(inventory.files) <= 250:
            cmd.extend(fe.rel_path for fe in inventory.files)
        else:
            cmd.append(".")

        try:
            outcome = run_tool_subprocess(cmd, cwd=scan_root, timeout_s=timeout_s)
        except OSError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.FAILED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message=f"Windows failed to spawn Semgrep ({exc}). Check Smart App Control.",
            )

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        if outcome.timed_out:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.TIMEOUT,
                tool_version=version_str,
                duration_ms=elapsed_ms,
                error_message=outcome.stderr,
            )

        try:
            payload = json.loads(outcome.stdout)
        except json.JSONDecodeError:
            err_msg = (outcome.stderr or outcome.stdout or f"Exit code {outcome.returncode}").strip()[:1000]
            if "socketpair" in err_msg.lower() or "unix.eacces" in err_msg.lower():
                return ToolExecutionResult(
                    tool_name=self.name,
                    status=ToolStatus.SKIPPED,
                    tool_version=version_str,
                    duration_ms=elapsed_ms,
                    error_message="Semgrep skipped: restricted sandbox denied OCaml Lwt socketpair().",
                )
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.FAILED,
                tool_version=version_str,
                duration_ms=elapsed_ms,
                error_message=err_msg,
            )

        findings: list[RawFinding] = []
        for item in payload.get("results", []):
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            rule_id = str(item.get("check_id", "semgrep-rule"))
            rel_path = normalize_rel_path(scan_root, str(item.get("path", "")))
            start_info = item.get("start") or {}
            end_info = item.get("end") or {}
            start_line = max(1, int(start_info.get("line") or 1))
            end_line = max(start_line, int(end_info.get("line") or start_line))
            cwe_id = _extract_cwe(meta)

            snippet = read_snippet_context(scan_root, rel_path, start_line, end_line)
            if not snippet:
                snippet = str(extra.get("lines", ""))

            sev_key = str(extra.get("severity", "WARNING")).upper()
            severity = _SEMGREP_SEVERITY.get(sev_key, Severity.MEDIUM)
            conf_raw = str(meta.get("confidence", "MEDIUM")).upper()
            confidence = Confidence(conf_raw.lower()) if conf_raw.lower() in {"high", "medium", "low"} else Confidence.MEDIUM

            owasp_raw = meta.get("owasp", "")
            if isinstance(owasp_raw, list) and owasp_raw:
                owasp_raw = str(owasp_raw[0])

            title = str(meta.get("short_title") or rule_id.split(".")[-1].replace("-", " ").replace("_", " ").title())
            findings.append(
                RawFinding(
                    tool_name=self.name,
                    rule_id=rule_id,
                    title=title,
                    vuln_family=_infer_vuln_family(rule_id, cwe_id, meta),
                    severity=severity,
                    confidence=confidence,
                    rel_path=rel_path,
                    start_line=start_line,
                    end_line=end_line,
                    start_col=start_info.get("col"),
                    end_col=end_info.get("col"),
                    snippet_masked=redact_text(snippet),
                    cwe_id=cwe_id,
                    owasp_hint=str(owasp_raw),
                    description=redact_text(str(extra.get("message", title))),
                )
            )

        return ToolExecutionResult(
            tool_name=self.name,
            status=ToolStatus.SUCCESS,
            tool_version=version_str,
            duration_ms=elapsed_ms,
            findings=findings,
        )
