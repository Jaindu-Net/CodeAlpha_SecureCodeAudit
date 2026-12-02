"""Self-contained XSS-safe offline HTML audit report exporter."""

from __future__ import annotations

import html

from scaudit.normalize.schema import ScanResult


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def render_html_report(scan: ScanResult) -> str:
    """Render an offline standalone HTML report with strict HTML entity escaping."""
    sb = scan.score_breakdown
    finding_blocks: list[str] = []
    for f in scan.findings:
        steps_html = "".join(f"<li>{_esc(step)}</li>" for step in f.enrichment.remediation_steps)
        tools_badges = " ".join(f'<span class="badge">{_esc(t)}</span>' for t in f.detected_by)
        finding_blocks.append(
            f"""
            <article class="card finding sev-{_esc(f.severity.value)}">
              <div class="finding-head">
                <span class="sev-pill sev-{_esc(f.severity.value)}">{_esc(f.severity.value.upper())}</span>
                <strong>{_esc(f.title)}</strong>
                <span class="muted">({_esc(f.id)})</span>
              </div>
              <div class="meta">
                <span><strong>File:</strong> <code>{_esc(f.location.rel_path)}:{f.location.start_line}</code></span>
                <span><strong>CWE:</strong> {_esc(f.cwe_id or 'N/A')}</span>
                <span><strong>OWASP:</strong> {_esc(f.owasp_category)}</span>
                <span><strong>CVSS v{_esc(f.cvss_version)}:</strong> {f.cvss_score}</span>
                <span><strong>Consensus:</strong> {f.consensus_count} ({tools_badges})</span>
              </div>
              <pre><code>{_esc(f.location.snippet_masked)}</code></pre>
              <p><strong>Why dangerous:</strong> {_esc(f.enrichment.why_dangerous)}</p>
              <p><strong>How to fix:</strong></p>
              <ul>{steps_html}</ul>
              <div class="examples">
                <div><strong>Insecure:</strong><pre><code>{_esc(f.enrichment.insecure_example)}</code></pre></div>
                <div><strong>Secure:</strong><pre><code>{_esc(f.enrichment.secure_example)}</code></pre></div>
              </div>
            </article>
            """
        )

    tool_rows = "".join(
        f"<tr><td>{_esc(tr.tool_name)}</td><td>{_esc(tr.status.value)}</td>"
        f"<td>{_esc(tr.tool_version or '-')}</td><td>{tr.finding_count}</td>"
        f"<td>{tr.duration_ms} ms</td><td>{_esc(tr.error_message or '-')}</td></tr>"
        for tr in scan.tool_runs
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecureCodeAudit Report — {_esc(scan.project_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px; margin-bottom: 16px; }}
  .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin: 16px 0; }}
  .metric {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; }}
  .grade {{ font-size: 2rem; font-weight: 800; color: #38bdf8; }}
  pre {{ background: #020617; color: #f8fafc; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.85rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; }}
  .sev-pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; margin-right: 8px; }}
  .sev-critical {{ background: #991b1b; color: #fecaca; }}
  .sev-high {{ background: #9a3412; color: #fed7aa; }}
  .sev-medium {{ background: #854d0e; color: #fef08a; }}
  .sev-low {{ background: #1e40af; color: #bfdbfe; }}
  .sev-info {{ background: #334155; color: #cbd5e1; }}
  .badge {{ background: #334155; padding: 2px 6px; border-radius: 4px; font-size: 0.75rem; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.85rem; color: #cbd5e1; margin: 8px 0; }}
  .examples {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
  .muted {{ color: #94a3b8; font-size: 0.85rem; }}
  @media (max-width: 720px) {{ .examples {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
  <div class="container">
    <header class="card">
      <h1>SecureCodeAudit Report — {_esc(scan.project_name)}</h1>
      <p class="muted">Scan ID: {_esc(scan.scan_id)} | Target: {_esc(scan.target_display)} | UTC: {_esc(scan.created_at)}</p>
      <div class="summary-grid">
        <div class="metric"><div class="muted">Security Grade</div><div class="grade">{_esc(sb.grade)} ({sb.score}/100)</div></div>
        <div class="metric"><div class="muted">Critical / High</div><div><strong>{sb.severity_counts.get('critical', 0)}</strong> / <strong>{sb.severity_counts.get('high', 0)}</strong></div></div>
        <div class="metric"><div class="muted">Medium / Low</div><div><strong>{sb.severity_counts.get('medium', 0)}</strong> / <strong>{sb.severity_counts.get('low', 0)}</strong></div></div>
        <div class="metric"><div class="muted">Files / LOC</div><div>{scan.total_files} / {scan.total_loc}</div></div>
      </div>
    </header>
    <section class="card">
      <h2>Analyzer Execution</h2>
      <table>
        <thead><tr><th>Tool</th><th>Status</th><th>Version</th><th>Findings</th><th>Duration</th><th>Notes</th></tr></thead>
        <tbody>{tool_rows}</tbody>
      </table>
    </section>
    <section>
      <h2>Findings ({len(scan.findings)})</h2>
      {"".join(finding_blocks) if finding_blocks else '<div class="card">No findings detected.</div>'}
    </section>
  </div>
</body>
</html>"""
