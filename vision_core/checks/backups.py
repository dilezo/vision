"""Local backup freshness check (zero network, inspects configured local directories/files)."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity


def _find_latest_non_empty(path: Path, max_depth: int = 2) -> tuple[Path | None, float]:
    if path.is_file():
        st = path.stat()
        return (path, st.st_mtime) if st.st_size > 0 else (None, 0.0)

    latest_path: Path | None = None
    latest_mtime = 0.0
    base_parts = len(path.parts)

    for root, dirs, files in os.walk(path):
        curr = Path(root)
        if len(curr.parts) - base_parts >= max_depth:
            dirs[:] = []
        for fname in files:
            fpath = curr / fname
            try:
                st = fpath.stat()
                if st.st_size > 0 and st.st_mtime > latest_mtime:
                    latest_mtime = st.st_mtime
                    latest_path = fpath
            except OSError:
                continue
    return latest_path, latest_mtime


def run_check(config: dict) -> CheckResult:
    """Verify age and presence of local backup files/directories defined in config."""
    targets = config.get("backups", {}).get("targets", [])
    if not targets:
        return CheckResult(
            name="backups",
            category="backups",
            status=Severity.LOW,
            summary="No local backup targets configured in config.json",
            tool_used="os.walk/stat",
            available=True,
            findings=[
                Finding(
                    id="backups:unconfigured",
                    category="backups",
                    severity=Severity.LOW,
                    title="No local backup targets configured",
                    detail="backups.targets is empty in config.json.",
                    remediation="Add your backup directory under backups.targets in config.json to monitor backup freshness.",
                    source="backups",
                )
            ],
            metadata={"targets_count": 0},
        )

    findings: list[Finding] = []
    now_ts = datetime.now(timezone.utc).timestamp()

    for target in targets:
        name = str(target.get("name", target.get("path", "backup")))
        raw_path = str(target.get("path", ""))
        max_age_h = float(target.get("max_age_hours", 48))
        safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", name)

        if not raw_path:
            continue
        p = Path(raw_path)
        if not p.exists():
            findings.append(
                Finding(
                    id=f"backups:missing:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Backup path not found: {name}",
                    detail=f"Configured path does not exist: {raw_path}",
                    remediation="Check disk mount or backup destination path.",
                    source="backups",
                )
            )
            continue

        latest_file, latest_mtime = _find_latest_non_empty(p)
        if not latest_file:
            findings.append(
                Finding(
                    id=f"backups:empty:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"No non-empty backup file found in {name}",
                    detail=f"Empty directory/file: {raw_path}",
                    remediation="Check the backup script or service (restic/borg/cron).",
                    source="backups",
                )
            )
            continue

        age_hours = round((now_ts - latest_mtime) / 3600.0, 1)
        if age_hours > max_age_h:
            findings.append(
                Finding(
                    id=f"backups:stale:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Backup '{name}' is stale ({age_hours}h > {max_age_h}h)",
                    detail=f"Newest file: {latest_file}",
                    remediation="Check backup job logs.",
                    source="backups",
                )
            )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = f"{len(targets)} target(s) checked, {len(findings)} alert(s)"
    return CheckResult(
        name="backups",
        category="backups",
        status=status,
        summary=summary,
        tool_used="os.walk/stat",
        available=True,
        findings=findings,
        metadata={"targets_count": len(targets)},
    )
