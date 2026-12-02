"""Finding enricher adding CWE metadata, OWASP Top 10:2025, CVSS, and remediation KB."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from scaudit.enrich.cvss import resolve_cvss
from scaudit.enrich.cwe_top25 import lookup_cwe
from scaudit.enrich.owasp_2025 import resolve_owasp
from scaudit.normalize.schema import Finding, FindingEnrichment

_KB_PATH = Path(__file__).resolve().parent / "knowledge_base.json"


@lru_cache(maxsize=1)
def load_knowledge_base() -> dict[str, dict]:
    """Load the local offline remediation knowledge base once."""
    return json.loads(_KB_PATH.read_text(encoding="utf-8"))


def enrich_finding(finding: Finding) -> Finding:
    """Populate CWE name, OWASP 2025 category, CVSS rating, and remediation examples."""
    kb = load_knowledge_base()
    kb_entry = kb.get(finding.vuln_family) or kb["general"]

    cwe_info = lookup_cwe(finding.cwe_id)
    cwe_name = cwe_info.name if cwe_info else finding.cwe_name

    owasp_2025, owasp_2021 = resolve_owasp(
        finding.cwe_id,
        finding.vuln_family,
        finding.owasp_category,
    )
    cvss_ver, cvss_score, cvss_vec, cvss_just = resolve_cvss(
        vuln_family=finding.vuln_family,
        severity=finding.severity,
        existing_version=finding.cvss_version,
        existing_score=finding.cvss_score,
        existing_vector=finding.cvss_vector,
    )

    remediation_steps = list(kb_entry.get("remediation_steps", []))
    if finding.fixed_version and finding.package_name:
        remediation_steps.insert(
            0,
            f"Upgrade `{finding.package_name}` from `{finding.package_version}` to `{finding.fixed_version}` or newer.",
        )

    enrichment = FindingEnrichment(
        why_dangerous=str(kb_entry.get("why_dangerous", "")),
        remediation_steps=remediation_steps,
        insecure_example=str(kb_entry.get("insecure_example", "")),
        secure_example=str(kb_entry.get("secure_example", "")),
        references=list(kb_entry.get("references", [])),
    )

    return finding.model_copy(
        update={
            "cwe_name": cwe_name,
            "owasp_category": owasp_2025,
            "owasp_2021_alias": owasp_2021,
            "cvss_version": cvss_ver,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vec,
            "cvss_justification": cvss_just,
            "enrichment": enrichment,
        }
    )


def enrich_findings(findings: list[Finding]) -> list[Finding]:
    """Enrich all findings in a scan."""
    return [enrich_finding(f) for f in findings]
