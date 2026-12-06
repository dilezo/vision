#!/usr/bin/env python3
"""Vision CLI — Lightweight security & exposure supervision (Linux & Windows)."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from vision_core import __version__
from vision_core.checks import CHECK_REGISTRY
from vision_core.config import load_config
from vision_core.diff import compute_diff, save_state
from vision_core.history import append_history, load_history
from vision_core.models import Report, Severity
from vision_core.output.console import render_console, render_modules_catalog
from vision_core.output.html import write_html
from vision_core.output.notify import send_webhook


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


def build_report(config: dict, only_check: str | None = None) -> Report:
    """Execute selected check modules and aggregate summary counts."""
    checks = []
    for name, fn in CHECK_REGISTRY:
        if only_check and name != only_check:
            continue
        checks.append(fn(config))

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
    }

    return Report(
        version=__version__,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        hostname=config["hostname"],
        os_name=platform.system(),
        os_version=platform.release(),
        platform=sys.platform,
        checks=checks,
        summary=summary,
    )


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdout()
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
    parser.add_argument("--notify", action="store_true", help="Send webhook alert on diff or HIGH/CRITICAL findings")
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
        help="Print all 14 supervision modules with their scope descriptions and exit",
    )
    args = parser.parse_args(argv)

    if args.list_modules:
        print(render_modules_catalog(no_color=args.no_color))
        return 0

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

    diff = compute_diff(report, state_file) if (args.diff or state_file.is_file()) else None

    if hist_enabled and not args.no_state and not args.check:
        recent_history = append_history(report, history_file, max_entries=hist_max)
    else:
        recent_history = load_history(history_file, limit=15) if hist_enabled else []

    if args.format in {"console", "all"}:
        print(render_console(report, diff=diff, no_color=args.no_color, history=recent_history, show_info=args.info))

    if args.format == "json":
        payload = report.to_dict()
        if diff is not None:
            payload["diff"] = diff
        print(json.dumps(payload, indent=2, ensure_ascii=False))

    if args.format in {"html", "all"}:
        html_path = (
            Path(args.output_html)
            if args.output_html
            else base_dir / config.get("report_dir", "reports") / "vision-report.html"
        )
        write_html(report, html_path, diff=diff, history=recent_history)
        if args.format == "all":
            print(f"[HTML] Report generated: {html_path}")

    if not args.no_state and not args.check:
        save_state(report, state_file)

    if args.notify:
        ok, msg = send_webhook(config.get("alerts", {}).get("webhook_url", ""), report, diff)
        print(f"[NOTIFY] {'OK' if ok else 'SKIP/ERR'}: {msg}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
