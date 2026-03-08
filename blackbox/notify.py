"""Notification support for scan results."""

import json
import httpx


def send_slack_notification(webhook_url: str, target: str, summary: dict, go_nogo: str):
    severity_emoji = {"CRITICAL": ":red_circle:", "HIGH": ":orange_circle:", "MEDIUM": ":large_yellow_circle:", "LOW": ":large_blue_circle:", "INFO": ":white_circle:"}

    findings_text = ""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = summary.get("by_severity", {}).get(sev, 0)
        if count > 0:
            findings_text += f"{severity_emoji.get(sev, '')} {sev}: {count}\n"

    go_emoji = ":white_check_mark:" if go_nogo == "GO" else ":no_entry:" if go_nogo == "NO-GO" else ":warning:"

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Security Scan: {target}"}
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Verdict:* {go_emoji} *{go_nogo}*\n*Total findings:* {summary.get('total_findings', 0)}"}
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Findings by severity:*\n{findings_text}"}
        },
    ]

    new_issues = summary.get("new_issues", 0)
    if new_issues > 0:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f":warning: *{new_issues} new issues detected (regression)*"}
        })

    payload = {"blocks": blocks}

    try:
        resp = httpx.post(webhook_url, json=payload, timeout=10)
        return {"ok": resp.status_code == 200, "status": resp.status_code}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def send_email_notification(smtp_config: dict, target: str, summary: dict, go_nogo: str, report_path: str = ""):
    import smtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart
    from email.mime.base import MIMEBase
    from email import encoders
    from pathlib import Path

    total = summary.get("total_findings", 0)
    criticals = summary.get("by_severity", {}).get("CRITICAL", 0)
    highs = summary.get("by_severity", {}).get("HIGH", 0)

    subject = f"[bbscan] {go_nogo} — {target} ({total} findings"
    if criticals:
        subject += f", {criticals} critical"
    if highs:
        subject += f", {highs} high"
    subject += ")"

    body = f"""Security Scan Results
=====================

Target: {target}
Verdict: {go_nogo}
Total Findings: {total}

By Severity:
"""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = summary.get("by_severity", {}).get(sev, 0)
        if count > 0:
            body += f"  {sev}: {count}\n"

    msg = MIMEMultipart()
    msg["From"] = smtp_config["from"]
    msg["To"] = smtp_config["to"]
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    if report_path and Path(report_path).exists():
        with open(report_path, "rb") as f:
            attachment = MIMEBase("application", "octet-stream")
            attachment.set_payload(f.read())
            encoders.encode_base64(attachment)
            attachment.add_header("Content-Disposition", f"attachment; filename={Path(report_path).name}")
            msg.attach(attachment)

    try:
        with smtplib.SMTP(smtp_config["host"], smtp_config.get("port", 587)) as server:
            server.starttls()
            server.login(smtp_config["user"], smtp_config["password"])
            server.send_message(msg)
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}
