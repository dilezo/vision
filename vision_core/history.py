"""Local rotating JSONL scan history (zero database, zero network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vision_core.models import Report, Severity


def load_history(history_file: Path, limit: int = 15) -> list[dict[str, Any]]:
    """Read up to the last `limit` history snapshots from JSONL."""
    if not history_file.is_file():
        return []
    entries: list[dict[str, Any]] = []
    try:
        for line in history_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                entries.append(json.loads(s))
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return entries[-limit:] if limit > 0 else entries


def append_history(report: Report, history_file: Path, max_entries: int = 90) -> list[dict[str, Any]]:
    """Append compact run summary to JSONL and trim to `max_entries`."""
    counts = report.summary.get("counts", {})
    entry = {
        "timestamp": report.timestamp,
        "overall_status": report.summary.get("overall_status", Severity.OK),
        "counts": {
            Severity.CRITICAL: counts.get(Severity.CRITICAL, 0),
            Severity.HIGH: counts.get(Severity.HIGH, 0),
            Severity.MEDIUM: counts.get(Severity.MEDIUM, 0),
            Severity.LOW: counts.get(Severity.LOW, 0),
            Severity.INFO: counts.get(Severity.INFO, 0),
        },
        "checks_run": report.summary.get("checks_run", len(report.checks)),
    }

    entries = load_history(history_file, limit=0)
    entries.append(entry)
    if max_entries > 0 and len(entries) > max_entries:
        entries = entries[-max_entries:]

    history_file.parent.mkdir(parents=True, exist_ok=True)
    history_file.write_text(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in entries) + "\n",
        encoding="utf-8",
    )
    return entries[-15:]
