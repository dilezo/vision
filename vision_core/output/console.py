"""Terminal dashboard renderer for local Linux/Windows inspection without exposing any port."""

from __future__ import annotations

import os
import sys
from typing import Any

from vision_core.checks import MODULE_DESCRIPTIONS
from vision_core.installer import get_install_guidance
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
    show_info: bool = False,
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

    elevated = report.summary.get("elevated", True)
    elev_hint = report.summary.get("elevation_hint", "")
    if elevated:
        lines.append(f" Privileges   : {_c('ADMIN / ROOT (full visibility)', Severity.OK, color)}")
    else:
        lines.append(f" Privileges   : {_c('STANDARD USER — PARTIAL VISIBILITY', Severity.MEDIUM, color)}")
        if elev_hint:
            lines.append(_c(f"                [!] {elev_hint}", Severity.MEDIUM, color))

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
    single_module = len(report.checks) == 1
    for chk in report.checks:
        tag = f"[{chk.status:<13}]"
        lines.append(f"  {_c(tag, chk.status, color)} {chk.name:<11} | {chk.summary} ({chk.tool_used})")
        if show_info or single_module:
            desc = MODULE_DESCRIPTIONS.get(chk.name, "")
            if desc:
                lines.append(_c(f"                  Scope: {desc}", "dim", color))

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
            if f.severity == Severity.NOT_INSTALLED:
                guide = get_install_guidance(f)
                if guide:
                    if guide.get("install_cmd_str"):
                        lines.append(f"             Install: {guide['install_cmd_str']}")
                    if guide.get("official_url"):
                        lines.append(f"             Docs   : {guide['official_url']}")
                    if guide.get("note"):
                        lines.append(f"             Note   : {guide['note']}")
                    lines.append(f"             Easy   : {guide['quick_cmd']}")
    else:
        lines.append("")
        lines.append(_c("  No anomalies detected.", Severity.OK, color))

    lines.append(_c(bar, "bold", color))
    return "\n".join(lines)


def render_modules_catalog(no_color: bool = False) -> str:
    """Render all 14 supervision modules and their scope descriptions."""
    color = _supports_color(no_color)
    lines: list[str] = []
    bar = "=" * 76
    lines.append(_c(bar, "bold", color))
    lines.append(_c(" VISION — Supervision Modules & Scope Reference", "bold", color))
    lines.append(_c(bar, "bold", color))
    for name, desc in MODULE_DESCRIPTIONS.items():
        lines.append(f"  {_c(f'{name:<12}', Severity.INFO, color)} | {desc}")
    lines.append(_c(bar, "bold", color))
    return "\n".join(lines)
