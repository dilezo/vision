"""Local backup freshness check (zero network by default; inspects local targets and Restic repos)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which

_REMOTE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+:")
_FRACTIONAL_TRUNC_RE = re.compile(r"(\.\d{6})\d+")
_EMPTY_RESTIC_SNAPSHOT_INFO: dict = {
    "count": 0,
    "latest_time": None,
    "age_hours": None,
    "short_id": "",
    "hostname": "",
    "paths": [],
}


def _is_remote_restic_repo(repo_str: str) -> bool:
    """Return True if repo_str uses a multi-char URI scheme (excluding Windows drive letters)."""
    return bool(_REMOTE_SCHEME_RE.match(repo_str.strip()))


def _parse_iso8601_timestamp(value: str) -> float | None:
    """Parse an ISO-8601 timestamp (including trailing 'Z' and >6 fractional digits) to UTC epoch seconds."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _FRACTIONAL_TRUNC_RE.sub(r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _parse_restic_snapshots(stdout: str, now_ts: float | None = None) -> dict:
    """Parse JSON output from `restic snapshots --json [--last]` and summarize the latest snapshot."""
    if not stdout or not stdout.strip():
        return dict(_EMPTY_RESTIC_SNAPSHOT_INFO)
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, TypeError, ValueError):
        return dict(_EMPTY_RESTIC_SNAPSHOT_INFO)

    if not isinstance(data, list) or not data:
        return dict(_EMPTY_RESTIC_SNAPSHOT_INFO)

    snapshots = [item for item in data if isinstance(item, dict)]
    if not snapshots:
        return dict(_EMPTY_RESTIC_SNAPSHOT_INFO)

    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()

    best_snap: dict | None = None
    best_ts: float | None = None
    for snap in snapshots:
        snap_ts = _parse_iso8601_timestamp(str(snap.get("time") or ""))
        if snap_ts is not None and (best_ts is None or snap_ts > best_ts):
            best_ts = snap_ts
            best_snap = snap

    if best_snap is None:
        best_snap = snapshots[-1]

    raw_paths = best_snap.get("paths")
    paths = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else []
    short_id = str(best_snap.get("short_id") or str(best_snap.get("id", ""))[:8])
    hostname = str(best_snap.get("hostname") or "")
    latest_time = best_snap.get("time") if best_ts is not None else None
    age_hours = round((now - best_ts) / 3600.0, 1) if best_ts is not None else None

    return {
        "count": len(data),
        "latest_time": latest_time,
        "age_hours": age_hours,
        "short_id": short_id,
        "hostname": hostname,
        "paths": paths,
    }


def _sanitize_restic_stderr(stderr: str, password_file: str = "", timed_out: bool = False) -> str:
    """Return a single-line redacted stderr summary truncated to 140 characters."""
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    msg = lines[0] if lines else ("Command timed out after 15s" if timed_out else "")
    if password_file:
        msg = msg.replace(password_file, "[REDACTED]")
    msg = re.sub(r"(--password(?:-file)?(?:=|\s+))(\S+)", r"\1[REDACTED]", msg)
    msg = re.sub(r"(RESTIC_PASSWORD\w*=)(\S+)", r"\1[REDACTED]", msg)
    if len(msg) > 140:
        msg = msg[:137] + "..."
    return msg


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


def _audit_local_targets(targets: list, findings: list[Finding], now_ts: float) -> None:
    """Inspect configured filesystem backup targets for presence and freshness."""
    for target in targets:
        if not isinstance(target, dict):
            continue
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


def _audit_restic_repos(restic_repos: list, findings: list[Finding], now_ts: float) -> list[dict]:
    """Audit configured Restic repositories locally without unsolicited network calls."""
    restic_meta: list[dict] = []
    restic_bin = which("restic")

    if not restic_bin:
        findings.append(
            Finding(
                id="backups:restic-missing",
                category="backups",
                severity=Severity.NOT_INSTALLED,
                title="Restic CLI is not installed",
                detail=f"{len(restic_repos)} Restic repository target(s) configured, but restic binary was not found on PATH.",
                remediation="Install restic (winget install restic.restic, apt install restic, or brew install restic) to audit local Restic repositories.",
                source="restic",
            )
        )
        for entry in restic_repos:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or entry.get("repo") or "restic")
            repo = str(entry.get("repo") or "").strip()
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "not_installed",
                    "age_hours": None,
                    "snapshot_id": "",
                }
            )
        return restic_meta

    for entry in restic_repos:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("repo") or "restic")
        repo = str(entry.get("repo") or "").strip()
        password_file = str(entry.get("password_file") or "").strip()
        max_age_h = float(entry.get("max_age_hours", 48))
        allow_remote = bool(entry.get("allow_remote", False))
        safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", name)

        if not repo:
            continue

        is_remote = _is_remote_restic_repo(repo)
        if is_remote and not allow_remote:
            findings.append(
                Finding(
                    id=f"backups:restic:remote-skipped:{safe_id}",
                    category="backups",
                    severity=Severity.INFO,
                    title=f"Remote Restic repo '{name}' skipped (100% local-first default)",
                    detail=f"Remote repository '{repo}' was skipped because allow_remote is false.",
                    remediation="Set allow_remote: true in backups.restic_repos entry to enable remote Restic queries.",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "skipped_remote",
                    "age_hours": None,
                    "snapshot_id": "",
                }
            )
            continue

        if not is_remote and not Path(repo).exists():
            findings.append(
                Finding(
                    id=f"backups:restic:missing:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Restic repository path not found: {name}",
                    detail=f"Configured local Restic repository path does not exist: {repo}",
                    remediation="Check disk mount or Restic repository path.",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "missing",
                    "age_hours": None,
                    "snapshot_id": "",
                }
            )
            continue

        cmd = [restic_bin, "-r", repo, "snapshots", "--json", "--last"]
        if password_file and Path(password_file).is_file():
            cmd.extend(["--password-file", password_file])

        res = run_cmd(cmd, timeout=15)
        if res.returncode != 0:
            err_msg = _sanitize_restic_stderr(res.stderr, password_file=password_file, timed_out=res.timed_out)
            findings.append(
                Finding(
                    id=f"backups:restic:error:{safe_id}",
                    category="backups",
                    severity=Severity.MEDIUM,
                    title=f"Unable to read Restic snapshots for '{name}'",
                    detail=err_msg or f"restic exited with code {res.returncode}.",
                    remediation="Verify repository permissions, lock status, or password_file / RESTIC_PASSWORD configuration.",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "error",
                    "age_hours": None,
                    "snapshot_id": "",
                }
            )
            continue

        snap_info = _parse_restic_snapshots(res.stdout, now_ts=now_ts)
        count = snap_info["count"]
        age_hours = snap_info["age_hours"]
        short_id = snap_info["short_id"]

        if count == 0 or age_hours is None:
            findings.append(
                Finding(
                    id=f"backups:restic:empty:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"No Restic snapshots found in '{name}'",
                    detail=f"Restic repository '{repo}' returned no snapshots.",
                    remediation="Check the Restic backup schedule and run a backup job.",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "empty",
                    "age_hours": None,
                    "snapshot_id": "",
                }
            )
        elif age_hours > max_age_h:
            findings.append(
                Finding(
                    id=f"backups:restic:stale:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Restic repo '{name}' is stale ({age_hours}h > {max_age_h}h)",
                    detail=f"Latest snapshot {short_id} ({snap_info.get('latest_time')}) is {age_hours}h old.",
                    remediation="Check Restic backup job logs.",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "stale",
                    "age_hours": age_hours,
                    "snapshot_id": short_id,
                }
            )
        else:
            findings.append(
                Finding(
                    id=f"backups:restic:ok:{safe_id}",
                    category="backups",
                    severity=Severity.INFO,
                    title=f"Restic repo '{name}' is fresh ({age_hours}h old, snapshot {short_id})",
                    detail=f"Latest snapshot {short_id} ({snap_info.get('latest_time')}), host={snap_info.get('hostname') or 'unknown'}.",
                    remediation="",
                    source="restic",
                )
            )
            restic_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "fresh",
                    "age_hours": age_hours,
                    "snapshot_id": short_id,
                }
            )

    return restic_meta


def run_check(config: dict) -> CheckResult:
    """Verify age and presence of local backup files/directories and Restic repos defined in config."""
    backups_cfg = config.get("backups", {}) or {}
    targets = backups_cfg.get("targets", []) or []
    restic_repos = backups_cfg.get("restic_repos", []) or []

    if not targets and not restic_repos:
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
            metadata={"targets_count": 0, "restic_count": 0, "restic_repos": []},
        )

    findings: list[Finding] = []
    now_ts = datetime.now(timezone.utc).timestamp()

    if targets:
        _audit_local_targets(targets, findings, now_ts)

    restic_meta: list[dict] = []
    if restic_repos:
        restic_meta = _audit_restic_repos(restic_repos, findings, now_ts)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    alert_count = sum(1 for f in findings if f.severity != Severity.INFO)
    if restic_repos:
        summary = f"{len(targets)} target(s) and {len(restic_repos)} Restic repo(s) checked, {alert_count} alert(s)"
        tool_used = "os.walk/stat + restic"
    else:
        summary = f"{len(targets)} target(s) checked, {alert_count} alert(s)"
        tool_used = "os.walk/stat"

    return CheckResult(
        name="backups",
        category="backups",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata={
            "targets_count": len(targets),
            "restic_count": len(restic_repos),
            "restic_repos": restic_meta,
        },
    )
