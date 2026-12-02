"""Normalize RawFinding records from diverse analyzers into canonical Finding objects."""

from __future__ import annotations

import hashlib
import re

from scaudit.analyzers.base import RawFinding
from scaudit.normalize.redact import redact_text
from scaudit.normalize.schema import CodeLocation, Finding

_DEFAULT_CWE_BY_FAMILY: dict[str, str] = {
    "sql-injection": "CWE-89",
    "command-injection": "CWE-78",
    "code-injection": "CWE-94",
    "xss": "CWE-79",
    "path-traversal": "CWE-22",
    "ssrf": "CWE-918",
    "xxe": "CWE-611",
    "insecure-deserialization": "CWE-502",
    "hardcoded-secret": "CWE-798",
    "weak-crypto": "CWE-328",
    "weak-randomness": "CWE-330",
    "tls-verification-disabled": "CWE-295",
    "debug-enabled": "CWE-489",
    "insecure-temp-file": "CWE-377",
    "vulnerable-dependency": "CWE-1395",
    "unpinned-dependency": "CWE-1104",
    "security-misconfiguration": "CWE-250",
    "memory-safety": "CWE-120",
}


def compute_base_fingerprint(raw: RawFinding) -> str:
    """Build a stable finding fingerprint across rescans of the same codebase."""
    if raw.package_name:
        key_material = f"{raw.rel_path}|{raw.vuln_family}|{raw.package_name.lower()}|{raw.advisory_id}"
    else:
        # Normalize whitespace in code snippet line so formatting tweaks don't break drift matching.
        first_line = ""
        for line in raw.snippet_masked.splitlines():
            stripped = re.sub(r"^\d+:\s*", "", line).strip()
            if stripped:
                first_line = re.sub(r"\s+", " ", stripped)
                break
        key_material = f"{raw.rel_path}|{raw.vuln_family}|{first_line or raw.start_line}"
    return hashlib.sha256(key_material.encode("utf-8", errors="replace")).hexdigest()[:16]


def map_raw_finding(raw: RawFinding) -> Finding:
    """Convert one tool-specific RawFinding into a canonical Finding."""
    cwe_id = raw.cwe_id or _DEFAULT_CWE_BY_FAMILY.get(raw.vuln_family, "")
    masked_snippet = redact_text(raw.snippet_masked)
    masked_desc = redact_text(raw.description)

    return Finding(
        fingerprint=compute_base_fingerprint(raw),
        title=raw.title,
        vuln_family=raw.vuln_family,
        severity=raw.severity,
        confidence=raw.confidence,
        consensus_count=1,
        detected_by=[raw.tool_name],
        source_rule_ids=[raw.rule_id],
        location=CodeLocation(
            rel_path=raw.rel_path,
            start_line=max(1, raw.start_line),
            end_line=max(max(1, raw.start_line), raw.end_line),
            start_col=raw.start_col,
            end_col=raw.end_col,
            snippet_masked=masked_snippet,
        ),
        cwe_id=cwe_id,
        owasp_category=raw.owasp_hint,
        cvss_version=raw.cvss_version or "3.1",
        cvss_score=raw.cvss_score if raw.cvss_score is not None else 0.0,
        cvss_vector=raw.cvss_vector,
        description=masked_desc,
        taint_trace=list(raw.taint_trace),
        package_name=raw.package_name,
        package_version=raw.package_version,
        fixed_version=raw.fixed_version,
        advisory_id=raw.advisory_id,
    )


def map_raw_findings(raw_findings: list[RawFinding]) -> list[Finding]:
    """Map a batch of RawFindings into canonical Findings."""
    return [map_raw_finding(item) for item in raw_findings]
