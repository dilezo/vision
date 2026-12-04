"""Lightweight optional webhook notification (stdlib urllib, no external deps)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from vision_core.models import Report, Severity


def should_notify(report: Report, diff: dict[str, Any] | None) -> bool:
    """Notify only when new findings appeared or CRITICAL/HIGH issues exist."""
    if diff and diff.get("has_previous") and diff.get("added"):
        return True
    counts = report.summary.get("counts", {})
    return (counts.get(Severity.CRITICAL, 0) + counts.get(Severity.HIGH, 0)) > 0


def send_webhook(webhook_url: str, report: Report, diff: dict[str, Any] | None) -> tuple[bool, str]:
    """Send concise JSON payload (compatible with Matrix/Slack/ntfy/generic webhooks)."""
    if not webhook_url:
        return False, "webhook_url not configured"
    if not should_notify(report, diff):
        return False, "no alert required (anti-noise)"

    counts = report.summary.get("counts", {})
    added_titles = [f.get("title", "") for f in (diff or {}).get("added", [])[:5]]
    text = (
        f"[Vision] {report.hostname} ({report.summary.get('overall_status')}) - "
        f"CRIT:{counts.get(Severity.CRITICAL, 0)} HIGH:{counts.get(Severity.HIGH, 0)} "
        f"MED:{counts.get(Severity.MEDIUM, 0)}"
    )
    if added_titles:
        text += "\nNew: " + " | ".join(added_titles)

    payload = json.dumps({"text": text, "msgtype": "m.text", "body": text}).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except urllib.error.URLError as exc:
        return False, str(exc)
