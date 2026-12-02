"""Markdown security audit report exporter."""

from __future__ import annotations

import re

from scaudit.normalize.schema import ScanResult

_DUNDER_RE = re.compile(r"(?<!`)(__[A-Za-z0-9_]+__)(?!`)")


def _wrap_dunder(text: str) -> str:
    """Wrap bare dunder tokens like __pycache__ in backticks to avoid Markdownlint MD050."""
    return _DUNDER_RE.sub(r"`\1`", text)


def render_markdown_report(scan: ScanResult) -> str:
    """Render a comprehensive Markdown report with summary, tool status, and findings."""
    sb = scan.score_breakdown
    lines: list[str] = [
        f"# SecureCodeAudit Report — {scan.project_name}",
        "",
        f"- **Scan ID:** `{scan.scan_id}`",
        f"- **Target:** `{scan.target_display}` ({scan.target_type.value})",
        f"- **Timestamp (UTC):** {scan.created_at}",
        f"- **Security Grade:** **{sb.grade}** ({sb.score}/100)",
        f"- **Files Analyzed:** {scan.total_files} ({scan.total_loc} LOC) | **Skipped:** {len(scan.skipped_files)}",
        f"- **Mode:** {'Offline (dependency network lookup skipped)' if scan.offline_mode else 'Online'}",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {sb.severity_counts.get('critical', 0)} | {sb.severity_counts.get('high', 0)} | "
        f"{sb.severity_counts.get('medium', 0)} | {sb.severity_counts.get('low', 0)} | "
        f"{sb.severity_counts.get('info', 0)} |",
        "",
        "## Scoring Transparency",
        "",
        f"- **Active Weighted Points:** {sb.active_weighted_points} across {sb.kloc} KLOC",
        f"- **Calculated Penalty:** {sb.penalty}",
        f"- **Grade Caps Applied:** {', '.join(sb.caps_applied) if sb.caps_applied else 'None'}",
        "",
        "## Analyzer Execution",
        "",
        "| Analyzer | Status | Version | Findings | Duration (ms) | Notes |",
        "| :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for tr in scan.tool_runs:
        ver_cell = f"`{tr.tool_version.replace('`', '')}`" if tr.tool_version else "-"
        note_cell = _wrap_dunder((tr.error_message or "-").replace("|", "\\|"))
        lines.append(
            f"| `{tr.tool_name}` | {tr.status.value} | {ver_cell} | "
            f"{tr.finding_count} | {tr.duration_ms} | {note_cell} |"
        )

    lines.extend(["", "## Top Riskiest Files", ""])
    risky_files = [fe for fe in scan.files if fe.finding_count > 0][:10]
    if risky_files:
        lines.extend(["| File | Language | LOC | Findings | Risk Score |", "| :--- | :--- | ---: | ---: | ---: |"])
        for fe in risky_files:
            lines.append(
                f"| `{fe.rel_path}` | {fe.language} | {fe.loc} | {fe.finding_count} | {fe.risk_score} |"
            )
    else:
        lines.append("No findings recorded across analyzed files.")

    lines.extend(["", "## Detailed Findings", ""])
    if not scan.findings:
        lines.append("No findings detected.")
    for idx, f in enumerate(scan.findings, start=1):
        tools_str = ", ".join(f.detected_by)
        lines.extend(
            [
                f"### {idx}. [{f.severity.value.upper()}] {f.title} (`{f.id}`)",
                "",
                f"- **Location:** `{f.location.rel_path}:{f.location.start_line}`",
                f"- **Classification:** `{f.cwe_id or 'N/A'}` ({f.cwe_name or 'General'}) | **{f.owasp_category}**",
                f"- **CVSS v{f.cvss_version}:** {f.cvss_score} (`{f.cvss_vector}`)",
                f"  - *Justification:* {f.cvss_justification}",
                f"- **Confidence & Consensus:** {f.confidence.value} ({f.consensus_count} tool(s): {tools_str})",
                f"- **Triage Status:** `{f.triage_status.value}`"
                + (f" — {f.triage_comment}" if f.triage_comment else ""),
                "",
            ]
        )
        if f.location.snippet_masked:
            lines.extend(["```text", f.location.snippet_masked, "```", ""])
        if f.enrichment.why_dangerous:
            lines.extend([f"**Why this is dangerous:** {_wrap_dunder(f.enrichment.why_dangerous)}", ""])
        if f.enrichment.remediation_steps:
            lines.extend(["**How to fix:**", ""])
            for step in f.enrichment.remediation_steps:
                lines.append(f"- {_wrap_dunder(step)}")
            lines.append("")

    if scan.skipped_files:
        lines.extend(["## Skipped / Unsupported Files", ""])
        for sf in scan.skipped_files[:50]:
            lines.append(f"- `{sf.rel_path}` — `{sf.reason}` ({_wrap_dunder(sf.detail)})")

    return "\n".join(lines).rstrip("\n") + "\n"
