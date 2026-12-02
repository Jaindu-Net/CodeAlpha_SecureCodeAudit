"""Auto-generated Secure Coding Guide tailored from vulnerability classes found in a scan."""

from __future__ import annotations

import html

from scaudit.normalize.schema import ScanResult, TriageStatus


def render_coding_guide(scan: ScanResult, fmt: str = "md") -> str:
    """Build a focused Secure Coding Guide covering only active vulnerability classes found."""
    active = [f for f in scan.findings if f.triage_status != TriageStatus.FALSE_POSITIVE]
    seen_families: dict[str, dict] = {}
    for f in active:
        if f.vuln_family in seen_families:
            seen_families[f.vuln_family]["count"] += 1
            continue
        seen_families[f.vuln_family] = {
            "count": 1,
            "cwe": f.cwe_id or "General",
            "cwe_name": f.cwe_name,
            "owasp": f.owasp_category,
            "enrichment": f.enrichment,
        }

    if fmt.lower() == "html":
        sections = []
        for fam, info in seen_families.items():
            enr = info["enrichment"]
            steps = "".join(f"<li>{html.escape(s)}</li>" for s in enr.remediation_steps)
            sections.append(
                f"<section><h2>{html.escape(fam)} ({info['count']} finding(s))</h2>"
                f"<p><strong>{html.escape(info['cwe'])}</strong> — {html.escape(info['owasp'])}</p>"
                f"<p>{html.escape(enr.why_dangerous)}</p>"
                f"<ul>{steps}</ul>"
                f"<pre><code># Insecure\n{html.escape(enr.insecure_example)}\n\n# Secure\n{html.escape(enr.secure_example)}</code></pre>"
                f"</section>"
            )
        body = "".join(sections) or "<p>No active vulnerability classes found in this scan.</p>"
        return (
            f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>Secure Coding Guide — {html.escape(scan.project_name)}</title>"
            f"<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0;}}pre{{background:#020617;padding:12px;border-radius:8px;overflow:auto;}}</style>"
            f"</head><body><h1>Secure Coding Guide — {html.escape(scan.project_name)}</h1>{body}</body></html>"
        )

    lines = [
        f"# Tailored Secure Coding Guide — {scan.project_name}",
        "",
        f"Generated automatically from active findings in scan `{scan.scan_id}`.",
        "",
    ]
    if not seen_families:
        lines.append("No active vulnerability classes were discovered in this scan.")
        return "\n".join(lines).rstrip("\n") + "\n"

    for fam, info in seen_families.items():
        enr = info["enrichment"]
        lines.extend(
            [
                f"## {fam} ({info['count']} finding(s))",
                "",
                f"- **CWE:** {info['cwe']} ({info['cwe_name'] or fam})",
                f"- **OWASP:** {info['owasp']}",
                "",
                f"**Why it matters:** {enr.why_dangerous}",
                "",
                "**Recommended Controls:**",
                "",
            ]
        )
        for step in enr.remediation_steps:
            lines.append(f"- {step}")
        lines.extend(
            [
                "",
                "**Insecure vs. Secure Example:**",
                "",
                "```python",
                "# Insecure",
                enr.insecure_example,
                "",
                "# Secure",
                enr.secure_example,
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip("\n") + "\n"
