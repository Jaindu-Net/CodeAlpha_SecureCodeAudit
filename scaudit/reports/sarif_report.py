"""SARIF 2.1.0 exporter compliant with the OASIS Static Analysis Results Interchange Format."""

from __future__ import annotations

import json

from scaudit import __app_name__, __version__
from scaudit.normalize.schema import ScanResult, Severity

_SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif_report(scan: ScanResult) -> str:
    """Render ScanResult as an OASIS SARIF 2.1.0 JSON document."""
    rules: list[dict] = []
    rule_index_by_id: dict[str, int] = {}
    results: list[dict] = []

    for finding in scan.findings:
        rule_id = finding.source_rule_ids[0] if finding.source_rule_ids else finding.vuln_family
        if rule_id not in rule_index_by_id:
            rule_index_by_id[rule_id] = len(rules)
            tags = [finding.vuln_family]
            if finding.cwe_id:
                tags.append(finding.cwe_id)
            if finding.owasp_category:
                tags.append(finding.owasp_category.split(" - ", 1)[0])
            rules.append(
                {
                    "id": rule_id,
                    "name": finding.title[:120],
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.enrichment.why_dangerous or finding.description or finding.title},
                    "help": {
                        "text": "\n".join(finding.enrichment.remediation_steps) or "Apply secure coding fix.",
                    },
                    "properties": {
                        "tags": tags,
                        "security-severity": f"{finding.cvss_score:.1f}",
                    },
                }
            )

        rule_idx = rule_index_by_id[rule_id]
        region: dict[str, int] = {
            "startLine": finding.location.start_line,
            "endLine": finding.location.end_line,
        }
        if finding.location.start_col is not None and finding.location.start_col >= 1:
            region["startColumn"] = finding.location.start_col
        if finding.location.end_col is not None and finding.location.end_col >= 1:
            region["endColumn"] = finding.location.end_col

        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": finding.description or finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.location.rel_path,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint or finding.id,
                },
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "consensusCount": finding.consensus_count,
                    "detectedBy": finding.detected_by,
                    "cweId": finding.cwe_id,
                    "owaspCategory": finding.owasp_category,
                    "cvssVersion": finding.cvss_version,
                    "cvssScore": finding.cvss_score,
                    "triageStatus": finding.triage_status.value,
                },
            }
        )

    sarif_doc = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": __app_name__,
                        "version": __version__,
                        "informationUri": "https://github.com/CodeAlpha_SecureCodeAudit",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "scanId": scan.scan_id,
                    "projectName": scan.project_name,
                    "grade": scan.score_breakdown.grade,
                    "score": scan.score_breakdown.score,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
