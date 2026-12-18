#!/usr/bin/env python3
"""Vision CLI — Lightweight security & exposure supervision (Linux & Windows)."""

from __future__ import annotations

import argparse
import ctypes
import getpass
import json
import os
import platform
import sys
import webbrowser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from vision_core import __version__
from vision_core.checks import CHECK_REGISTRY
from vision_core.config import load_config
from vision_core.diff import compute_diff, save_state
from vision_core.history import append_history, load_history
from vision_core.installer import (
    collect_tool_readiness,
    detect_missing_tools,
    has_graphical_ui,
    prompt_and_install_missing,
    prompt_missing_prelaunch,
    refresh_process_path,
)
from vision_core.mitre import enrich_report_mitre
from vision_core.models import Report, Severity
from vision_core.output.progress import ScanProgress
from vision_core.output.console import render_console, render_modules_catalog, render_tools_catalog
from vision_core.output.html import write_html


def _ensure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def is_elevated() -> bool:
    """Return True if Vision is running with Administrator (Windows) or root (POSIX) privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def elevation_context() -> tuple[bool, str]:
    """Return (is_elevated, partial_visibility_hint) tailored to the current OS."""
    if is_elevated():
        return True, ""
    if os.name == "nt":
        return (
            False,
            "Running without Administrator rights — Windows Defender Firewall inbound rules, Security Event Log (Event 4625), "
            "BitLocker status, and protected system details could not be fully verified. Re-run in an elevated Administrator terminal for 100% coverage.",
        )
    if sys.platform == "darwin":
        return (
            False,
            "Running without root privileges — system-wide socket PIDs and root-owned configs "
            "could not be fully verified. Re-run with sudo for 100% coverage.",
        )
    return (
        False,
        "Running without root privileges — /etc/shadow empty passwords, S.M.A.R.T. health, other users' "
        "crons/SSH keys, socket PIDs, and firewall/auth logs could not be fully verified. Re-run with sudo for 100% coverage.",
    )


_SCAN_WORKERS = 6


def _running_label(futures: dict) -> str:
    """Names of the modules still running, for the progress line."""
    pending = [name for fut, name in futures.items() if not fut.done()]
    if not pending:
        return "finalizing"
    return ", ".join(pending[:3]) + (f" +{len(pending) - 3}" if len(pending) > 3 else "")


def build_report(config: dict, only_check: str | None = None) -> Report:
    """Execute selected check modules and aggregate summary counts."""
    selected = [(name, fn) for name, fn in CHECK_REGISTRY if not only_check or name == only_check]
    results: dict[str, object] = {}
    # Modules mostly wait on external commands: run them concurrently. Report order stays
    # the registry order whatever the completion order.
    pool = ThreadPoolExecutor(max_workers=max(1, min(_SCAN_WORKERS, len(selected))), thread_name_prefix="vision-check")
    try:
        with ScanProgress(total=len(selected)) as progress:
            futures = {pool.submit(fn, config): name for name, fn in selected}
            progress.update(0, _running_label(futures))
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                progress.update(len(results), _running_label(futures))
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
    checks = [results[name] for name, _ in selected]

    ignored_ids = {str(fid).strip() for fid in (config.get("ignore_finding_ids") or []) if str(fid).strip()}
    if ignored_ids:
        for chk in checks:
            kept = [f for f in chk.findings if f.id not in ignored_ids]
            if len(kept) != len(chk.findings):
                chk.findings = kept
                chk.status = Severity.highest([f.severity for f in kept], default=Severity.OK)

    counts = Counter()
    for chk in checks:
        for f in chk.findings:
            counts[f.severity] += 1

    overall = Severity.highest(
        [chk.status for chk in checks if chk.status not in {Severity.INFO, Severity.NOT_INSTALLED}],
        default=Severity.OK,
    )
    elevated, elev_hint = elevation_context()
    summary = {
        "overall_status": overall,
        "elevated": elevated,
        "elevation_hint": elev_hint,
        "counts": {
            Severity.CRITICAL: counts.get(Severity.CRITICAL, 0),
            Severity.HIGH: counts.get(Severity.HIGH, 0),
            Severity.MEDIUM: counts.get(Severity.MEDIUM, 0),
            Severity.LOW: counts.get(Severity.LOW, 0),
            Severity.INFO: counts.get(Severity.INFO, 0),
            Severity.NOT_INSTALLED: counts.get(Severity.NOT_INSTALLED, 0),
        },
        "checks_run": len(checks),
        "tool_readiness": collect_tool_readiness(),
    }

    report = Report(
        version=__version__,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        hostname=config["hostname"],
        os_name=platform.system(),
        os_version=platform.release(),
        platform=sys.platform,
        checks=checks,
        summary=summary,
    )
    enrich_report_mitre(report)
    return report


def _format_scp_command(html_path: Path, hostname: str) -> str:
    """Build a ready-to-copy `scp` command for downloading the generated HTML report from SSH/headless hosts."""
    try:
        user = getpass.getuser() or "user"
    except Exception:
        user = "user"
    ssh_conn = os.environ.get("SSH_CONNECTION", "").split()
    host = ssh_conn[2] if len(ssh_conn) >= 3 else (hostname or "<server-ip>")
    ssh_port = ssh_conn[3] if len(ssh_conn) >= 4 and ssh_conn[3].isdigit() else ""
    port_flag = f"-P {ssh_port} " if (ssh_port and ssh_port != "22") else ""
    return f"scp {port_flag}{user}@{host}:{html_path.resolve()} ./{html_path.name}"


def _format_scp_open_commands(html_path: Path, hostname: str) -> dict[str, str]:
    """Build ready-to-copy commands that download the report via `scp` and open it in Firefox/Chrome/Edge or default browser."""
    scp_cmd = _format_scp_command(html_path, hostname)
    fname = html_path.name
    return {
        "scp": scp_cmd,
        "powershell": f"{scp_cmd}; if ($?) {{ Start-Process .\\{fname} }}",
        "unix": (
            f"{scp_cmd} && (xdg-open ./{fname} 2>/dev/null "
            f"|| open ./{fname} 2>/dev/null "
            f"|| firefox ./{fname} 2>/dev/null "
            f"|| google-chrome ./{fname} 2>/dev/null "
            f"|| microsoft-edge ./{fname} 2>/dev/null)"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdout()
    refresh_process_path()
    parser = argparse.ArgumentParser(description="Vision — Lightweight security & exposure supervision")
    parser.add_argument("--config", help="Path to config.json", default=None)
    parser.add_argument(
        "--format",
        choices=["console", "json", "html", "all"],
        default="console",
        help="Output format (default: console)",
    )
    parser.add_argument("--output-html", default=None, help="Path for static HTML report")
    parser.add_argument("--diff", action="store_true", help="Compare against state/last_report.json")
    parser.add_argument("--no-state", action="store_true", help="Do not update state/last_report.json or history")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument(
        "--check",
        choices=[name for name, _ in CHECK_REGISTRY],
        default=None,
        help="Run a single check module",
    )
    parser.add_argument(
        "--sast",
        action="store_true",
        help="Enable Semgrep SAST scan inside the appsec module (on-demand only, disabled in daily runs)",
    )
    parser.add_argument(
        "--info",
        action="store_true",
        help="Show module scope descriptions in console output",
    )
    parser.add_argument(
        "--list-modules",
        action="store_true",
        help="Print all supervision modules with their scope descriptions and exit",
    )
    parser.add_argument(
        "--tools",
        action="store_true",
        help="Print global tool coverage & readiness for this OS (installed, missing, or N/A) and exit",
    )
    parser.add_argument(
        "--launch",
        action="store_true",
        help="Auto-detect OS and UI environment: generate & open HTML report on desktop, or run CLI console in headless/SSH sessions.",
    )
    parser.add_argument(
        "--install-missing",
        action="store_true",
        help="Prompt interactively to install detected NOT INSTALLED optional security tools (requires user confirmation).",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Auto-confirm installing all missing optional tools without per-tool prompts (use with --install-missing or --launch).",
    )
    args = parser.parse_args(argv)

    if args.list_modules:
        print(render_modules_catalog(no_color=args.no_color))
        return 0

    if args.tools:
        print(render_tools_catalog(collect_tool_readiness(), no_color=args.no_color))
        return 0

    prelaunch_offered = False
    if args.launch and not args.install_missing and (sys.stdin.isatty() or args.yes):
        prompt_missing_prelaunch(auto_yes=args.yes)
        prelaunch_offered = True

    base_dir = Path(__file__).resolve().parent
    config = load_config(args.config, base_dir=base_dir)
    if args.sast:
        config.setdefault("appsec", {})["enable_sast"] = True
    report = build_report(config, only_check=args.check)

    state_dir = base_dir / config.get("state_dir", "state")
    state_file = state_dir / "last_report.json"
    history_file = state_dir / "history.jsonl"
    hist_cfg = config.get("history", {})
    hist_enabled = bool(hist_cfg.get("enabled", True))
    hist_max = int(hist_cfg.get("max_entries", 90))

    diff_mode = args.diff or args.launch or state_file.is_file()
    diff = compute_diff(report, state_file) if diff_mode else None

    if hist_enabled and not args.no_state and not args.check:
        recent_history = append_history(report, history_file, max_entries=hist_max)
    else:
        recent_history = load_history(history_file, limit=15) if hist_enabled else []

    output_format = args.format
    open_html = False
    if args.launch:
        if has_graphical_ui():
            output_format = "all"
            open_html = True
        else:
            output_format = "all"
            open_html = False

    if output_format in {"console", "all"}:
        print(render_console(report, diff=diff, no_color=args.no_color, history=recent_history, show_info=args.info))

    if output_format == "json":
        payload = report.to_dict()
        if diff is not None:
            payload["diff"] = diff
        print(json.dumps(payload, indent=2, ensure_ascii=False))

    if output_format in {"html", "all"}:
        html_path = (
            Path(args.output_html)
            if args.output_html
            else base_dir / config.get("report_dir", "reports") / "vision-report.html"
        )
        write_html(report, html_path, diff=diff, history=recent_history)
        if output_format == "all":
            print(f"[HTML] Report generated: {html_path}")
        if open_html:
            html_uri = html_path.resolve().as_uri()
            print(f"[HTML] Opening in browser: {html_uri}")
            try:
                webbrowser.open(html_uri)
            except Exception:
                pass
        elif not has_graphical_ui():
            scp_cmds = _format_scp_open_commands(html_path, report.hostname)
            print(
                "[SCP ] Download & open in your local browser (default / Firefox / Chrome / Edge):\n"
                f"       PowerShell : {scp_cmds['powershell']}\n"
                f"       Linux/macOS: {scp_cmds['unix']}"
            )

    if not args.no_state and not args.check:
        save_state(report, state_file)

    missing = detect_missing_tools(report)
    if args.install_missing:
        return prompt_and_install_missing(report, auto_yes=args.yes)
    if args.launch and missing and sys.stdin.isatty() and not prelaunch_offered:
        print(
            f"[Tip] {len(missing)} optional tool(s) are not installed. "
            "Run 'python vision.py --install-missing' to install them interactively."
        )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        # Ctrl+C: exit quietly instead of dumping a traceback (130 = 128 + SIGINT).
        print("\n[Vision] Interrupted by user.", file=sys.stderr)
        raise SystemExit(130) from None
