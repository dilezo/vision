"""Terminal dashboard renderer for local Linux/Windows inspection without exposing any port."""

from __future__ import annotations

import os
import sys
from typing import Any

from vision_core.models import Report, Severity

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    Severity.CRITICAL: "\033[91m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[94m",
    Severity.NOT_INSTALLED: "\033[95m",
    Severity.OK: "\033[92m",
}


def _supports_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # Enable VT100 ANSI sequences on Windows console
    return sys.stdout.isatty()


def _c(text: str, key: str, color: bool) -> str:
    if not color or key not in ANSI:
        return text
    return f"{ANSI[key]}{text}{ANSI['reset']}"


def render_console(
    report: Report,
    diff: dict[str, Any] | None = None,
    no_color: bool = False,
    history: list[dict[str, Any]] | None = None,
) -> str:
    """Render a concise ASCII-safe terminal dashboard."""
    color = _supports_color(no_color)
    lines: list[str] = []
    bar = "=" * 76
    lines.append(_c(bar, "bold", color))
    lines.append(
        _c(f" VISION v{report.version} | {report.hostname} ({report.os_name} {report.os_version})", "bold", color)
    )
    lines.append(_c(f" Date: {report.timestamp}", "dim", color))
    lines.append(_c(bar, "bold", color))

    counts = report.summary.get("counts", {})
    badges = [
        _c(f"CRIT:{counts.get(Severity.CRITICAL, 0)}", Severity.CRITICAL, color),
        _c(f"HIGH:{counts.get(Severity.HIGH, 0)}", Severity.HIGH, color),
        _c(f"MED:{counts.get(Severity.MEDIUM, 0)}", Severity.MEDIUM, color),
        _c(f"LOW:{counts.get(Severity.LOW, 0)}", Severity.LOW, color),
        _c(f"INFO:{counts.get(Severity.INFO, 0)}", Severity.INFO, color),
    ]
    overall = report.summary.get("overall_status", Severity.OK)
    lines.append(f" Global status: {_c(overall, overall, color)}  |  " + "  ".join(badges))

    if diff and diff.get("has_previous"):
        added = len(diff.get("added", []))
        resolved = len(diff.get("resolved", []))
        lines.append(
            f" Diff since {diff.get('previous_timestamp', '?')}: "
            + _c(f"+{added} new", Severity.HIGH if added else "dim", color)
            + " / "
            + _c(f"-{resolved} resolved", Severity.OK if resolved else "dim", color)
        )
    if history:
        lines.append(_c(f" Local history: {len(history)} recent scan(s) recorded", "dim", color))

    lines.append("")
    lines.append(" [MODULES]")
    for chk in report.checks:
        tag = f"[{chk.status:<13}]"
        lines.append(f"  {_c(tag, chk.status, color)} {chk.name:<11} | {chk.summary} ({chk.tool_used})")

    all_findings = [f for chk in report.checks for f in chk.findings]
    all_findings.sort(key=lambda f: -Severity.rank(f.severity))

    if all_findings:
        lines.append("")
        lines.append(" [FINDINGS & ACTIONS]")
        for f in all_findings:
            tag = f"[{f.severity:<13}]"
            lines.append(f"  {_c(tag, f.severity, color)} {f.title}")
            if f.detail:
                for dline in f.detail.splitlines()[:3]:
                    lines.append(f"             Detail : {dline}")
            if f.remediation:
                lines.append(f"             Action : {f.remediation}")
    else:
        lines.append("")
        lines.append(_c("  No anomalies detected.", Severity.OK, color))

    lines.append(_c(bar, "bold", color))
    return "\n".join(lines)
