"""Report generation in HTML and JSON formats."""

import json
import html
from datetime import datetime, timezone
from pathlib import Path


def generate_json_report(target: str, messages: list, findings: list, comparison: dict | None = None) -> dict:
    report = {
        "scan_metadata": {
            "target": target,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": "bbscan",
            "version": "0.1.0",
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": {},
        },
        "findings": findings,
        "regression": comparison,
    }

    for f in findings:
        sev = f.get("severity", "INFO")
        report["summary"]["by_severity"][sev] = report["summary"]["by_severity"].get(sev, 0) + 1

    # Extract final assessment from the last text message
    for msg in reversed(messages):
        if isinstance(msg, dict) and msg.get("role") == "assistant":
            content = msg.get("content", [])
            if isinstance(content, list):
                for block in content:
                    if hasattr(block, "type") and block.type == "text":
                        report["assessment"] = block.text
                        break
            break

    return report


def generate_html_report(target: str, messages: list, findings: list, comparison: dict | None = None) -> str:
    report_data = generate_json_report(target, messages, findings, comparison)
    severity_colors = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#2563eb",
        "INFO": "#6b7280",
    }

    severity_counts = report_data["summary"]["by_severity"]
    total = report_data["summary"]["total_findings"]

    # Build severity badges
    badges_html = ""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = severity_counts.get(sev, 0)
        if count > 0:
            color = severity_colors.get(sev, "#6b7280")
            badges_html += f'<span class="badge" style="background:{color}">{sev}: {count}</span>\n'

    # Build findings table
    findings_rows = ""
    for f in sorted(findings, key=lambda x: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(x.get("severity", "INFO"))):
        sev = f.get("severity", "INFO")
        color = severity_colors.get(sev, "#6b7280")
        findings_rows += f"""<tr>
            <td><span class="sev" style="background:{color}">{html.escape(sev)}</span></td>
            <td>{html.escape(f.get('type', f.get('title', 'Unknown')))}</td>
            <td><code>{html.escape(f.get('endpoint', f.get('url', 'N/A')))}</code></td>
            <td>{html.escape(f.get('issue', f.get('evidence', 'N/A')))}</td>
            <td>{html.escape(f.get('remediation', ''))}</td>
        </tr>"""

    # Build regression section
    regression_html = ""
    if comparison:
        new_count = comparison.get("new_count", 0)
        resolved_count = comparison.get("resolved_count", 0)
        persistent_count = comparison.get("persistent_count", 0)
        prev_date = comparison.get("previous_scan_date", "Unknown")

        regression_html = f"""
        <div class="section">
            <h2>Regression Analysis</h2>
            <p>Compared with previous scan: {html.escape(str(prev_date))}</p>
            <div class="regression-grid">
                <div class="reg-card {'reg-bad' if new_count > 0 else 'reg-ok'}">
                    <div class="reg-num">{new_count}</div>
                    <div>New Issues</div>
                </div>
                <div class="reg-card reg-good">
                    <div class="reg-num">{resolved_count}</div>
                    <div>Resolved</div>
                </div>
                <div class="reg-card {'reg-warn' if persistent_count > 0 else 'reg-ok'}">
                    <div class="reg-num">{persistent_count}</div>
                    <div>Persistent</div>
                </div>
            </div>
        </div>"""

    # Extract assessment text
    assessment_html = ""
    assessment = report_data.get("assessment", "")
    if assessment:
        # Convert markdown-ish text to basic HTML
        lines = assessment.split("\n")
        for line in lines:
            line = line.strip()
            if line.startswith("# "):
                assessment_html += f"<h2>{html.escape(line[2:])}</h2>\n"
            elif line.startswith("## "):
                assessment_html += f"<h3>{html.escape(line[3:])}</h3>\n"
            elif line.startswith("### "):
                assessment_html += f"<h4>{html.escape(line[4:])}</h4>\n"
            elif line.startswith("- "):
                assessment_html += f"<li>{html.escape(line[2:])}</li>\n"
            elif line.startswith("|"):
                continue  # Skip markdown tables since we render our own
            elif line:
                assessment_html += f"<p>{html.escape(line)}</p>\n"

    go_nogo = "UNKNOWN"
    assessment_lower = assessment.lower()
    if "no-go" in assessment_lower or "no go" in assessment_lower:
        go_nogo = "NO-GO"
    elif " go " in assessment_lower or assessment_lower.endswith("go") or "go recommendation" in assessment_lower:
        go_nogo = "GO"

    go_color = "#dc2626" if go_nogo == "NO-GO" else "#16a34a" if go_nogo == "GO" else "#d97706"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Scan Report — {html.escape(target)}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    h1 {{ font-size: 1.8rem; margin-bottom: 0.5rem; }}
    h2 {{ font-size: 1.4rem; margin-bottom: 1rem; color: #f8fafc; }}
    .header {{ background: #1e293b; border-radius: 12px; padding: 2rem; margin-bottom: 2rem; border: 1px solid #334155; }}
    .meta {{ color: #94a3b8; font-size: 0.9rem; margin-top: 0.5rem; }}
    .section {{ background: #1e293b; border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem; border: 1px solid #334155; }}
    .badges {{ display: flex; gap: 0.5rem; margin: 1rem 0; flex-wrap: wrap; }}
    .badge {{ padding: 0.4rem 1rem; border-radius: 20px; color: white; font-weight: 600; font-size: 0.85rem; }}
    .verdict {{ display: inline-block; padding: 0.5rem 2rem; border-radius: 8px; font-size: 1.5rem; font-weight: 700; color: white; background: {go_color}; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
    th {{ text-align: left; padding: 0.75rem; background: #0f172a; color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; }}
    td {{ padding: 0.75rem; border-top: 1px solid #334155; font-size: 0.9rem; vertical-align: top; }}
    tr:hover {{ background: #334155; }}
    .sev {{ padding: 0.2rem 0.6rem; border-radius: 4px; color: white; font-weight: 600; font-size: 0.75rem; }}
    code {{ background: #334155; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.85rem; }}
    .regression-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-top: 1rem; }}
    .reg-card {{ background: #0f172a; border-radius: 8px; padding: 1.5rem; text-align: center; border: 1px solid #334155; }}
    .reg-num {{ font-size: 2rem; font-weight: 700; margin-bottom: 0.5rem; }}
    .reg-bad {{ border-color: #dc2626; }} .reg-bad .reg-num {{ color: #dc2626; }}
    .reg-good {{ border-color: #16a34a; }} .reg-good .reg-num {{ color: #16a34a; }}
    .reg-warn {{ border-color: #d97706; }} .reg-warn .reg-num {{ color: #d97706; }}
    .reg-ok .reg-num {{ color: #94a3b8; }}
    .assessment {{ line-height: 1.7; }} .assessment p {{ margin-bottom: 0.75rem; }} .assessment li {{ margin-left: 1.5rem; margin-bottom: 0.3rem; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>Security Scan Report</h1>
        <div class="meta">Target: <strong>{html.escape(target)}</strong></div>
        <div class="meta">Date: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</div>
        <div class="badges">{badges_html}</div>
        <div style="margin-top:1rem"><span class="verdict">{go_nogo}</span></div>
    </div>

    <div class="section">
        <h2>Findings ({total})</h2>
        <table>
            <thead><tr><th>Severity</th><th>Type</th><th>Endpoint</th><th>Details</th><th>Remediation</th></tr></thead>
            <tbody>{findings_rows}</tbody>
        </table>
    </div>

    {regression_html}

    <div class="section">
        <h2>Full Assessment</h2>
        <div class="assessment">{assessment_html}</div>
    </div>
</div>
</body>
</html>"""


def save_report(target: str, messages: list, findings: list, comparison: dict | None = None,
                output_dir: str = ".", fmt: str = "html") -> str:
    slug = target.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_").strip("_")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    if fmt == "json" or fmt == "both":
        json_file = output_path / f"report_{slug}_{timestamp}.json"
        report = generate_json_report(target, messages, findings, comparison)
        json_file.write_text(json.dumps(report, indent=2, default=str))
        if fmt == "json":
            return str(json_file)

    if fmt == "html" or fmt == "both":
        html_file = output_path / f"report_{slug}_{timestamp}.html"
        html_content = generate_html_report(target, messages, findings, comparison)
        html_file.write_text(html_content)
        if fmt == "html":
            return str(html_file)

    if fmt == "both":
        return f"{json_file}, {html_file}"

    return ""
