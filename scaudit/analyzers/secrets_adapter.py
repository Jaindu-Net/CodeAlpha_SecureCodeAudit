"""Secrets scanner combining detect-secrets plugins with custom entropy/regex checks."""

from __future__ import annotations

import logging
import math
import re
import time
from pathlib import Path

from scaudit.analyzers.base import RawFinding, ToolExecutionResult, read_snippet_context
from scaudit.core.inventory import InventoryResult
from scaudit.normalize.redact import redact_text
from scaudit.normalize.schema import Confidence, Severity, ToolStatus
from scaudit.storage.repository import ScanRepository

logger = logging.getLogger("scaudit.secrets")

_PROVIDER_PATTERNS: tuple[tuple[str, str, re.Pattern[str], Severity], ...] = (
    (
        "aws-access-key",
        "AWS Access Key ID exposed in source",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16,}\b"),
        Severity.CRITICAL,
    ),
    (
        "github-token",
        "GitHub personal/app access token exposed",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        Severity.CRITICAL,
    ),
    (
        "stripe-secret-key",
        "Stripe secret API key exposed",
        re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        Severity.CRITICAL,
    ),
    (
        "google-api-key",
        "Google API key exposed",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        Severity.HIGH,
    ),
    (
        "slack-token",
        "Slack API token exposed",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
        Severity.HIGH,
    ),
    (
        "private-key-header",
        "Private cryptographic key material embedded in source",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "uri-embedded-password",
        "Database or service URL contains embedded credentials",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/@\"']+:[^@\s\"']+@[^\s\"']+"),
        Severity.HIGH,
    ),
    (
        "jwt-hardcoded",
        "Hardcoded JSON Web Token (JWT) literal detected",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        Severity.MEDIUM,
    ),
)

_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|secret_key|api_key|apikey|access_token|"
    r"auth_token|private_key|client_secret|jwt_secret|signing_key)\b\s*[:=]\s*"
    r"[\"']([^\"'\r\n]{8,120})[\"']"
)

_PLACEHOLDER_MARKERS = (
    "changeme",
    "placeholder",
    "your_api_key",
    "your-secret",
    "replace_me",
    "<secret>",
    "<token>",
    "<password>",
    "***",
    "[redacted]",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _is_placeholder(val: str) -> bool:
    lowered = val.strip().lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    # Reject repeated single char strings like "aaaaaaaaaaaa"
    return len(set(lowered)) <= 3


class SecretsAdapter:
    """Detect hardcoded credentials/keys via detect-secrets + custom patterns, always masked."""

    name = "secrets"
    supports_offline = True

    def check_available(self) -> tuple[bool, str, str]:
        try:
            import detect_secrets  # noqa: PLC0415

            ver = getattr(detect_secrets, "__version__", "installed")
            return True, f"detect-secrets {ver} + regex/entropy", ""
        except ImportError:
            return (
                True,
                "built-in regex/entropy only (detect-secrets not installed)",
                "Install detect-secrets: python -m pip install detect-secrets",
            )

    def _scan_with_detect_secrets(
        self,
        scan_root: Path,
        rel_paths: list[str],
    ) -> list[RawFinding]:
        try:
            from detect_secrets import SecretsCollection  # noqa: PLC0415
            from detect_secrets.settings import default_settings  # noqa: PLC0415
        except ImportError:
            return []

        findings: list[RawFinding] = []
        collection = SecretsCollection()
        abs_files = [str((scan_root / rp).resolve()) for rp in rel_paths]
        with default_settings():
            for abs_f in abs_files:
                try:
                    collection.scan_file(abs_f)
                except Exception as exc:
                    logger.debug("detect-secrets skipped %s: %s", abs_f, exc)

        for raw_file, secret_set in collection.data.items():
            try:
                rel_path = Path(raw_file).resolve().relative_to(scan_root.resolve()).as_posix()
            except ValueError:
                rel_path = raw_file.replace("\\", "/")
            for secret in secret_set:
                line_no = max(1, int(secret.line_number or 1))
                literal = str(getattr(secret, "secret_value", "") or "")
                snippet = read_snippet_context(scan_root, rel_path, line_no, line_no)
                masked_snippet = redact_text(snippet, extra_literals=[literal] if literal else ())
                findings.append(
                    RawFinding(
                        tool_name=self.name,
                        rule_id=f"detect-secrets.{secret.type.lower().replace(' ', '-')}",
                        title=f"Hardcoded secret ({secret.type})",
                        vuln_family="hardcoded-secret",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        rel_path=rel_path,
                        start_line=line_no,
                        end_line=line_no,
                        snippet_masked=masked_snippet,
                        cwe_id="CWE-798",
                        description=f"detect-secrets flagged a potential {secret.type} (value masked).",
                    )
                )
        return findings

    def _scan_custom_patterns(self, scan_root: Path, rel_paths: list[str]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for rel_path in rel_paths:
            fpath = scan_root / rel_path
            try:
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue

            for line_no, line in enumerate(lines, start=1):
                if len(line) > 2000:
                    # Skip minified single-line bundles to avoid noisy entropy hits.
                    continue

                matched_literals: list[str] = []
                matched_this_line = False
                for rule_id, title, pattern, severity in _PROVIDER_PATTERNS:
                    match = pattern.search(line)
                    if not match:
                        continue
                    literal = match.group(0)
                    matched_literals.append(literal)
                    matched_this_line = True
                    snippet = read_snippet_context(scan_root, rel_path, line_no, line_no)
                    findings.append(
                        RawFinding(
                            tool_name=self.name,
                            rule_id=f"secrets.{rule_id}",
                            title=title,
                            vuln_family="hardcoded-secret",
                            severity=severity,
                            confidence=Confidence.HIGH,
                            rel_path=rel_path,
                            start_line=line_no,
                            end_line=line_no,
                            snippet_masked=redact_text(snippet, extra_literals=matched_literals),
                            cwe_id="CWE-798",
                            description=f"{title}. Detected secret literal is masked in all outputs.",
                        )
                    )

                if matched_this_line:
                    continue

                kv_match = _GENERIC_SECRET_ASSIGN_RE.search(line)
                if kv_match:
                    secret_val = kv_match.group(1)
                    if _is_placeholder(secret_val):
                        continue
                    entropy = _shannon_entropy(secret_val)
                    severity = Severity.HIGH if entropy >= 3.2 or len(secret_val) >= 16 else Severity.MEDIUM
                    snippet = read_snippet_context(scan_root, rel_path, line_no, line_no)
                    findings.append(
                        RawFinding(
                            tool_name=self.name,
                            rule_id="secrets.hardcoded-credential-assignment",
                            title="Hardcoded password or API secret assignment",
                            vuln_family="hardcoded-secret",
                            severity=severity,
                            confidence=Confidence.MEDIUM if entropy < 3.2 else Confidence.HIGH,
                            rel_path=rel_path,
                            start_line=line_no,
                            end_line=line_no,
                            snippet_masked=redact_text(snippet, extra_literals=[secret_val]),
                            cwe_id="CWE-798",
                            description="Credential literal assigned directly in source/config (masked).",
                        )
                    )

        return findings

    def run(
        self,
        scan_root: Path,
        inventory: InventoryResult,
        *,
        timeout_s: int,
        offline: bool,
        repo: ScanRepository | None = None,
    ) -> ToolExecutionResult:
        del timeout_s, offline, repo
        t0 = time.perf_counter()
        _, version_str, _ = self.check_available()

        candidate_paths = [
            fe.rel_path
            for fe in inventory.files
            if fe.language != "Lockfile"
        ]
        if not candidate_paths:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No non-lockfile text files to inspect for secrets.",
            )

        ds_findings = self._scan_with_detect_secrets(scan_root, candidate_paths)
        custom_findings = self._scan_custom_patterns(scan_root, candidate_paths)

        # Deduplicate same-line hits between detect-secrets and custom patterns within this adapter.
        seen_lines: set[tuple[str, int]] = set()
        merged: list[RawFinding] = []
        for item in [*custom_findings, *ds_findings]:
            key = (item.rel_path, item.start_line)
            if key in seen_lines:
                continue
            seen_lines.add(key)
            merged.append(item)

        return ToolExecutionResult(
            tool_name=self.name,
            status=ToolStatus.SUCCESS,
            tool_version=version_str,
            duration_ms=int((time.perf_counter() - t0) * 1000),
            findings=merged,
        )
