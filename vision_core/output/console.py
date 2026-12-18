"""Terminal dashboard renderer for local Linux/Windows inspection without exposing any port."""

from __future__ import annotations

import os
import sys
from typing import Any

from vision_core.checks import MODULE_DESCRIPTIONS
from vision_core.installer import get_install_guidance
from vision_core.models import Report, Severity
from vision_core.output.html import _build_config_exclusion, _extract_fix_command

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "fix_label": "\033[1;92m",
    "fix_text": "\033[96m",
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
        sep_line = _c("  " + "-" * 74, "dim", color)
        for idx, f in enumerate(all_findings):
            if idx > 0:
                lines.append(sep_line)
            tag = f"[{f.severity:<13}]"
            lines.append(f"  {_c(tag, f.severity, color)} {f.title}")
            if f.detail:
                for dline in f.detail.splitlines()[:3]:
                    lines.append(f"             {_c('Detail :', 'dim', color)} {dline}")
            if f.remediation:
                fix_cmd = _extract_fix_command(f.remediation)
                if fix_cmd:
                    if f.remediation.strip() != fix_cmd:
                        lines.append(f"             {_c('Fix    :', 'fix_label', color)} {f.remediation}")
                    else:
                        lines.append(f"             {_c('Fix    :', 'fix_label', color)}")
                    lines.append(f"               {_c(fix_cmd, 'fix_text', color)}")
                else:
                    lines.append(f"             {_c('Fix    :', 'fix_label', color)}")
                    lines.append(f"               {_c(f.remediation, 'fix_text', color)}")
            if f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}:
                cfg_lbl, cfg_snippet = _build_config_exclusion(f)
                lines.append(f"             {_c('Exclude:', 'dim', color)} {cfg_lbl} -> {cfg_snippet}")
            if f.severity == Severity.NOT_INSTALLED:
                guide = get_install_guidance(f)
                if guide:
                    if guide.get("install_cmd_str"):
                        lines.append(f"             {_c('Install:', 'fix_label', color)} {_c(guide['install_cmd_str'], 'fix_text', color)}")
                    if guide.get("official_url"):
                        lines.append(f"             {_c('Docs   :', 'dim', color)} {guide['official_url']}")
                    if guide.get("note"):
                        lines.append(f"             {_c('Note   :', 'dim', color)} {guide['note']}")
                    lines.append(f"             {_c('Easy   :', 'fix_label', color)} {_c(guide['quick_cmd'], 'fix_text', color)}")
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


def render_tools_catalog(tools: list[dict], no_color: bool = False) -> str:
    """Render OS-aware optional security tool coverage and readiness."""
    color = _supports_color(no_color)
    lines: list[str] = []
    bar = "=" * 76
    installed_tools = [t for t in tools if t.get("status") == "installed"]
    missing_tools = [t for t in tools if t.get("status") == "not_installed"]
    other_os_tools = [t for t in tools if t.get("status") == "not_applicable"]

    lines.append(_c(bar, "bold", color))
    lines.append(_c(" VISION — Global Tool Coverage & Readiness", "bold", color))
    lines.append(
        f" Installed: {_c(str(len(installed_tools)), Severity.OK, color)}  |  "
        f"Missing (compatible): {_c(str(len(missing_tools)), Severity.NOT_INSTALLED, color)}  |  "
        f"Other OS: {_c(str(len(other_os_tools)), 'dim', color)}"
    )
    lines.append(_c(bar, "bold", color))

    sections = [
        ("Missing (Compatible with this OS)", missing_tools, "[NOT INSTALLED]", Severity.NOT_INSTALLED),
        ("Installed on this Host", installed_tools, "[INSTALLED]", Severity.OK),
        ("Other OS / Not Applicable", other_os_tools, "[OTHER OS]", "dim"),
    ]
    for title, items, tag, style_key in sections:
        if not items:
            continue
        lines.append("")
        lines.append(_c(f" [{title}]", "bold", color))
        pad = " " * max(0, 15 - len(tag))
        for item in items:
            mod = str(item.get("module", ""))
            name = str(item.get("display_name") or item.get("tool", ""))
            tool_id = str(item.get("tool", ""))
            label = f"{name} ({tool_id})" if tool_id and tool_id.lower() != name.lower() else name
            lines.append(f"  {_c(tag, style_key, color)}{pad} {mod:<12} | {label}")
            if item.get("status") == "not_installed":
                if item.get("install_cmd_str"):
                    lines.append(f"                    Install: {item['install_cmd_str']}")
                if item.get("official_url"):
                    lines.append(f"                    Docs   : {item['official_url']}")
                if item.get("note"):
                    lines.append(f"                    Note   : {item['note']}")
            elif item.get("status") == "installed":
                if item.get("official_url"):
                    lines.append(_c(f"                    Docs   : {item['official_url']}", "dim", color))
            else:
                supp = ", ".join(str(s) for s in item.get("supported_os", ()))
                if supp:
                    lines.append(_c(f"                    OS     : {supp}", "dim", color))
                if item.get("official_url"):
                    lines.append(_c(f"                    Docs   : {item['official_url']}", "dim", color))

    if missing_tools:
        py_exe = "python" if os.name == "nt" else "python3"
        lines.append("")
        lines.append(
            _c(
                f" Tip: Run '{py_exe} vision.py --install-missing' to install missing compatible tools interactively.",
                Severity.INFO,
                color,
            )
        )

    lines.append(_c(bar, "bold", color))
    return "\n".join(lines)
