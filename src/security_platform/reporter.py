"""Unified HTML dashboard report generator."""

import html
from datetime import datetime, timezone


def _svg_gauge(score: float, label: str, size: int = 120) -> str:
    cx, cy, r = size // 2, size // 2, size // 2 - 10
    circumference = 2 * 3.14159 * r
    offset = circumference * (1 - score / 100)
    color = "#22c55e" if score >= 80 else "#eab308" if score >= 60 else "#ef4444"
    return f'''<svg width="{size}" height="{size + 20}" viewBox="0 0 {size} {size + 20}">
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#1e293b" stroke-width="8"/>
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="8"
    stroke-dasharray="{circumference}" stroke-dashoffset="{offset:.1f}"
    transform="rotate(-90 {cx} {cy})" stroke-linecap="round"/>
  <text x="{cx}" y="{cy+5}" text-anchor="middle" font-size="20" font-weight="bold" fill="{color}">{score:.0f}%</text>
  <text x="{cx}" y="{size+15}" text-anchor="middle" font-size="11" fill="#94a3b8">{html.escape(label)}</text>
</svg>'''


def _svg_bar(items: list[tuple[str, float]], width: int = 400, bar_height: int = 24) -> str:
    h = len(items) * (bar_height + 10) + 10
    bars = []
    for i, (label, value) in enumerate(items):
        y = i * (bar_height + 10) + 5
        w = max(2, value / 100 * (width - 120))
        color = "#22c55e" if value >= 80 else "#eab308" if value >= 60 else "#ef4444"
        bars.append(
            f'<text x="0" y="{y + bar_height - 6}" font-size="11" fill="#94a3b8">{html.escape(label)}</text>'
            f'<rect x="120" y="{y}" width="{w:.0f}" height="{bar_height}" rx="4" fill="{color}" opacity="0.8"/>'
            f'<text x="{120 + w + 5:.0f}" y="{y + bar_height - 6}" font-size="11" fill="#e2e8f0">{value:.0f}%</text>'
        )
    return f'<svg width="{width}" height="{h}" viewBox="0 0 {width} {h}">{"".join(bars)}</svg>'


def _severity_badge(severity: str) -> str:
    colors = {"critical": "#dc2626", "high": "#f97316", "medium": "#eab308", "low": "#22c55e"}
    bg = colors.get(severity, "#64748b")
    return f'<span style="background:{bg};color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600">{html.escape(severity.upper())}</span>'


def _pipeline_table(steps: list[dict[str, str]]) -> str:
    rows = []
    for i, step in enumerate(steps):
        icon = "&#10004;" if step["status"] == "complete" else "&#9679;"
        color = "#22c55e" if step["status"] == "complete" else "#eab308"
        rows.append(
            f'<tr><td style="color:{color};font-size:16px">{icon}</td>'
            f'<td>{i+1}</td>'
            f'<td>{html.escape(step["step"])}</td>'
            f'<td>{html.escape(step.get("detail", ""))}</td></tr>'
        )
    return f'''<table style="border-collapse:collapse;width:100%">
<tr style="border-bottom:1px solid #334155"><th></th><th>#</th><th>Step</th><th>Detail</th></tr>
{"".join(rows)}</table>'''


CSS = """
body{background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:20px}
.container{max-width:1000px;margin:0 auto}
h1{color:#22c55e;border-bottom:2px solid #1e293b;padding-bottom:12px}
h2{color:#38bdf8;margin-top:32px}
.card{background:#1e293b;border-radius:8px;padding:20px;margin:16px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px;text-align:center}
table{width:100%;border-collapse:collapse}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid #334155}
th{color:#94a3b8;font-weight:600;font-size:12px;text-transform:uppercase}
.finding-row:hover{background:#334155}
.footer{text-align:center;color:#64748b;margin-top:40px;padding:20px;border-top:1px solid #1e293b;font-size:12px}
@media print{body{background:#fff;color:#000}h1{color:#16a34a}h2{color:#0284c7}.card{background:#f8fafc;border:1px solid #e2e8f0}}
"""


def generate_posture_report(result, output: str = "dashboard.html") -> str:
    assessment = result.assessment

    gauge_html = '<div class="grid">'
    gauge_html += _svg_gauge(assessment.overall_score, "Overall Score", 140)
    gauge_html += _svg_gauge(result.detection_coverage, "Detection Coverage", 140)
    gauge_html += '</div>'

    domain_items = [(d.domain, d.score) for d in assessment.domain_scores]
    domain_bar = _svg_bar(domain_items, 500)

    findings_rows = ""
    for f in result.top_findings:
        findings_rows += (
            f'<tr class="finding-row"><td>{_severity_badge(f.severity)}</td>'
            f'<td>{html.escape(f.domain)}</td>'
            f'<td>{html.escape(f.title)}</td>'
            f'<td>{html.escape(f.source_tool)}</td>'
            f'<td>{html.escape(f.remediation)}</td></tr>'
        )

    pipeline_html = _pipeline_table(result.pipeline_steps)

    report = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Security Posture Dashboard</title>
<style>{CSS}</style></head>
<body><div class="container">
<h1>Security Posture Dashboard</h1>
<p style="color:#64748b">Generated: {html.escape(result.timestamp)}</p>

<h2>Executive Summary</h2>
<div class="card">
<p>Overall security posture grade: <strong style="font-size:24px;color:{'#22c55e' if assessment.overall_score >= 80 else '#eab308' if assessment.overall_score >= 60 else '#ef4444'}">{assessment.overall_grade}</strong></p>
{gauge_html}
</div>

<h2>Domain Scores</h2>
<div class="card">{domain_bar}</div>

<h2>Top Priority Findings</h2>
<div class="card">
<table>
<tr><th>Severity</th><th>Domain</th><th>Finding</th><th>Source</th><th>Remediation</th></tr>
{findings_rows}
</table>
</div>

<h2>Pipeline Execution</h2>
<div class="card">{pipeline_html}</div>

<div class="footer">Security Platform -- Unified posture assessment across 27 defensive security tools</div>
</div></body></html>"""

    with open(output, "w") as f:
        f.write(report)
    return output


def generate_workflow_report(result, workflow_name: str, output: str = "report.html") -> str:
    steps = getattr(result, "pipeline_steps", [])
    pipeline_html = _pipeline_table(steps) if steps else "<p>No pipeline steps recorded.</p>"

    sections = []

    if hasattr(result, "attack_result") and result.attack_result:
        ar = result.attack_result
        sections.append(f"""<h2>Attack Simulation Results</h2>
<div class="card">
<p>{ar.total} techniques executed -- {ar.detection_rate}% detected</p>
<p>Blocked: {ar.blocked} | Alerted: {ar.alerted} | Not Detected: {ar.not_detected}</p>
<p>Detection gaps: {', '.join(ar.gaps) if ar.gaps else 'None'}</p>
</div>""")

    if hasattr(result, "gap_analysis") and result.gap_analysis:
        ga = result.gap_analysis
        sections.append(f"""<h2>Detection Gap Analysis</h2>
<div class="card">
<p>{ga.coverage_pct}% technique coverage ({ga.covered} covered, {ga.partial} partial, {ga.uncovered} uncovered)</p>
<p>Gaps: {', '.join(ga.gaps) if ga.gaps else 'None'}</p>
</div>""")

    if hasattr(result, "hunt_plan") and result.hunt_plan:
        hp = result.hunt_plan
        hyp_rows = ""
        for h in hp.hypotheses:
            hyp_rows += (
                f'<tr><td>{html.escape(h.hypothesis_id)}</td>'
                f'<td>{html.escape(h.title)}</td>'
                f'<td>{html.escape(h.technique_id)}</td>'
                f'<td>{_severity_badge(h.priority)}</td></tr>'
            )
        sections.append(f"""<h2>Hunt Hypotheses</h2>
<div class="card"><table>
<tr><th>ID</th><th>Hypothesis</th><th>Technique</th><th>Priority</th></tr>
{hyp_rows}</table></div>""")

    if hasattr(result, "new_rules_suggested") and result.new_rules_suggested:
        rule_rows = ""
        for r in result.new_rules_suggested:
            rule_rows += (
                f'<tr><td>{html.escape(r["technique_id"])}</td>'
                f'<td>{html.escape(r["name"])}</td>'
                f'<td>{html.escape(r["suggested_rule"])}</td>'
                f'<td>{_severity_badge(r["priority"])}</td></tr>'
            )
        sections.append(f"""<h2>Suggested Detection Rules</h2>
<div class="card"><table>
<tr><th>Technique</th><th>Name</th><th>Rule File</th><th>Priority</th></tr>
{rule_rows}</table></div>""")

    if hasattr(result, "phish_result") and result.phish_result:
        pr = result.phish_result
        sections.append(f"""<h2>Phishing Analysis</h2>
<div class="card">
<p>Risk Score: {pr.risk_score}/100 -- Verdict: {html.escape(pr.verdict)}</p>
<p>SPF: {'Pass' if pr.spf_pass else 'Fail'} | DKIM: {'Pass' if pr.dkim_pass else 'Fail'} | DMARC: {'Pass' if pr.dmarc_pass else 'Fail'}</p>
<p>{pr.urls_found} URLs found, {pr.attachments_found} attachments, {len(pr.iocs)} IOCs extracted</p>
</div>""")

    if hasattr(result, "enriched_iocs") and result.enriched_iocs:
        ioc_rows = ""
        for ioc in result.enriched_iocs:
            ioc_rows += (
                f'<tr><td>{html.escape(ioc["type"])}</td>'
                f'<td><code>{html.escape(ioc["value"])}</code></td>'
                f'<td>{html.escape(ioc.get("vt_score", "N/A"))}</td>'
                f'<td>{html.escape(ioc.get("context", ""))}</td></tr>'
            )
        sections.append(f"""<h2>Enriched IOCs</h2>
<div class="card"><table>
<tr><th>Type</th><th>Value</th><th>VT Score</th><th>Context</th></tr>
{ioc_rows}</table></div>""")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    title = workflow_name.replace("-", " ").title()

    report = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{html.escape(title)} Report</title>
<style>{CSS}</style></head>
<body><div class="container">
<h1>{html.escape(title)} Report</h1>
<p style="color:#64748b">Generated: {now}</p>

<h2>Pipeline Execution</h2>
<div class="card">{pipeline_html}</div>

{"".join(sections)}

<div class="footer">Security Platform -- Automated workflow report</div>
</div></body></html>"""

    with open(output, "w") as f:
        f.write(report)
    return output
