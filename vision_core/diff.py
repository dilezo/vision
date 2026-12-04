"""State persistence and baseline diff computation between runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vision_core.models import Report


def _flatten_findings(report_dict: dict[str, Any]) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for check in report_dict.get("checks", []):
        for finding in check.get("findings", []):
            fid = finding.get("id")
            if fid:
                mapping[fid] = finding
    return mapping


def compute_diff(current_report: Report, state_file: Path) -> dict[str, Any]:
    """Compare current findings against previous saved report without failing on missing/corrupt state."""
    curr_dict = current_report.to_dict()
    curr_map = _flatten_findings(curr_dict)

    if not state_file.is_file():
        return {
            "has_previous": False,
            "previous_timestamp": None,
            "added": [],
            "resolved": [],
            "unchanged_count": len(curr_map),
        }

    try:
        prev_dict = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {
            "has_previous": False,
            "previous_timestamp": None,
            "added": [],
            "resolved": [],
            "unchanged_count": len(curr_map),
        }

    prev_map = _flatten_findings(prev_dict)
    added_ids = sorted(set(curr_map) - set(prev_map))
    resolved_ids = sorted(set(prev_map) - set(curr_map))
    unchanged = len(set(curr_map) & set(prev_map))

    return {
        "has_previous": True,
        "previous_timestamp": prev_dict.get("timestamp"),
        "added": [curr_map[fid] for fid in added_ids],
        "resolved": [prev_map[fid] for fid in resolved_ids],
        "unchanged_count": unchanged,
    }


def save_state(report: Report, state_file: Path) -> None:
    """Persist the latest report JSON to the state file."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
