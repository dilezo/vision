"""Local backup freshness check (zero network by default; inspects local targets, Restic, and Borg repos)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import CmdResult, _decode_bytes, run_cmd, which

_REMOTE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+:")
_BORG_SCP_REMOTE_RE = re.compile(r"^[a-zA-Z0-9._-]+@[^:\\/]+:")
_FRACTIONAL_TRUNC_RE = re.compile(r"(\.\d{6})\d+")
_EMPTY_RESTIC_SNAPSHOT_INFO: dict = {
    "count": 0,
    "latest_time": None,
    "age_hours": None,
    "short_id": "",
    "hostname": "",
    "paths": [],
}
_EMPTY_BORG_ARCHIVE_INFO: dict = {
    "count": 0,
    "archive_name": "",
    "short_id": "",
    "age_hours": None,
}


def _is_remote_restic_repo(repo_str: str) -> bool:
    """Return True if repo_str uses a multi-char URI scheme (excluding Windows drive letters)."""
    return bool(_REMOTE_SCHEME_RE.match(repo_str.strip()))


def _is_remote_borg_repo(repo_str: str) -> bool:
    """Return True if repo_str targets a remote Borg repository (ssh:// or user@host:)."""
    cleaned = repo_str.strip()
    return (
        cleaned.lower().startswith("ssh://")
        or bool(_REMOTE_SCHEME_RE.match(cleaned))
        or bool(_BORG_SCP_REMOTE_RE.match(cleaned))
    )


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


def _parse_borg_list(stdout: str, now_ts: float | None = None) -> dict:
    """Parse JSON output from `borg list --json --last 1` and summarize the latest archive."""
    if not stdout or not stdout.strip():
        return dict(_EMPTY_BORG_ARCHIVE_INFO)
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, TypeError, ValueError):
        return dict(_EMPTY_BORG_ARCHIVE_INFO)

    if not isinstance(data, dict):
        return dict(_EMPTY_BORG_ARCHIVE_INFO)

    raw_archives = data.get("archives")
    if not isinstance(raw_archives, list) or not raw_archives:
        return dict(_EMPTY_BORG_ARCHIVE_INFO)

    archives = [item for item in raw_archives if isinstance(item, dict)]
    if not archives:
        return dict(_EMPTY_BORG_ARCHIVE_INFO)

    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()

    best_arch: dict | None = None
    best_ts: float | None = None
    for arch in archives:
        arch_ts = _parse_iso8601_timestamp(str(arch.get("time") or ""))
        if arch_ts is not None and (best_ts is None or arch_ts > best_ts):
            best_ts = arch_ts
            best_arch = arch

    if best_arch is None:
        best_arch = archives[-1]

    archive_name = str(best_arch.get("name") or "")
    short_id = str(best_arch.get("short_id") or str(best_arch.get("id") or "")[:8])
    age_hours = round((now - best_ts) / 3600.0, 1) if best_ts is not None else None

    return {
        "count": len(archives),
        "archive_name": archive_name,
        "short_id": short_id,
        "age_hours": age_hours,
    }


def _sanitize_borg_stderr(
    stderr: str,
    passphrase_file: str = "",
    passphrase: str = "",
    timed_out: bool = False,
) -> str:
    """Return a single-line redacted Borg stderr summary truncated to 140 characters."""
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    msg = lines[0] if lines else ("Command timed out after 15s" if timed_out else "")
    if passphrase:
        msg = msg.replace(passphrase, "[REDACTED]")
    if passphrase_file:
        msg = msg.replace(passphrase_file, "[REDACTED]")
    msg = re.sub(r"(BORG_PASSPHRASE\w*=)(\S+)", r"\1[REDACTED]", msg)
    if len(msg) > 140:
        msg = msg[:137] + "..."
    return msg


def _run_borg_cmd(args: list[str], env: dict[str, str], timeout: int = 15) -> CmdResult:
    """Execute Borg CLI safely with explicit environment and non-interactive stdio."""
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
            shell=False,
            env=env,
        )
        return CmdResult(
            returncode=proc.returncode,
            stdout=_decode_bytes(proc.stdout),
            stderr=_decode_bytes(proc.stderr),
        )
    except FileNotFoundError:
        return CmdResult(returncode=127, stdout="", stderr=f"Command not found: {args[0]}", not_found=True)
    except OSError as exc:
        return CmdResult(returncode=126, stdout="", stderr=str(exc), not_found=True)
    except subprocess.TimeoutExpired as exc:
        return CmdResult(
            returncode=124,
            stdout=_decode_bytes(exc.stdout),
            stderr=_decode_bytes(exc.stderr),
            timed_out=True,
        )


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


def _audit_borg_repos(borg_repos: list, findings: list[Finding], now_ts: float) -> list[dict]:
    """Audit configured Borg repositories locally without unsolicited network calls."""
    borg_meta: list[dict] = []
    borg_bin = which("borg")

    if not borg_bin:
        findings.append(
            Finding(
                id="backups:borg-missing",
                category="backups",
                severity=Severity.NOT_INSTALLED,
                title="BorgBackup CLI is not installed",
                detail=f"{len(borg_repos)} Borg repository target(s) configured, but borg binary was not found on PATH.",
                remediation="Install borgbackup (apt install borgbackup, dnf install borgbackup, or brew install borgbackup) to audit local Borg repositories.",
                source="borg",
            )
        )
        for entry in borg_repos:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or entry.get("repo") or "borg")
            repo = str(entry.get("repo") or "").strip()
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "not_installed",
                    "age_hours": None,
                    "archive_name": "",
                    "short_id": "",
                }
            )
        return borg_meta

    for entry in borg_repos:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("repo") or "borg")
        repo = str(entry.get("repo") or "").strip()
        passphrase_file = str(entry.get("passphrase_file") or "").strip()
        max_age_h = float(entry.get("max_age_hours", 48))
        allow_remote = bool(entry.get("allow_remote", False))
        safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", name)

        if not repo:
            continue

        is_remote = _is_remote_borg_repo(repo)
        if is_remote and not allow_remote:
            findings.append(
                Finding(
                    id=f"backups:borg:remote-skipped:{safe_id}",
                    category="backups",
                    severity=Severity.INFO,
                    title=f"Remote Borg repo '{name}' skipped (100% local-first default)",
                    detail=f"Remote repository '{repo}' was skipped because allow_remote is false.",
                    remediation="Set allow_remote: true in backups.borg_repos entry to enable remote Borg queries.",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "skipped_remote",
                    "age_hours": None,
                    "archive_name": "",
                    "short_id": "",
                }
            )
            continue

        if not is_remote and not Path(repo).exists():
            findings.append(
                Finding(
                    id=f"backups:borg:missing:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Borg repository path not found: {name}",
                    detail=f"Configured local Borg repository path does not exist: {repo}",
                    remediation="Check disk mount or Borg repository path.",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "missing",
                    "age_hours": None,
                    "archive_name": "",
                    "short_id": "",
                }
            )
            continue

        env = os.environ.copy()
        env["BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK"] = "no"
        passphrase_secret = ""
        if passphrase_file:
            pf_path = Path(passphrase_file)
            if pf_path.is_file():
                try:
                    passphrase_secret = pf_path.read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
                    env["BORG_PASSPHRASE"] = passphrase_secret
                except OSError as exc:
                    findings.append(
                        Finding(
                            id=f"backups:borg:error:{safe_id}",
                            category="backups",
                            severity=Severity.MEDIUM,
                            title=f"Unable to read Borg passphrase file for '{name}'",
                            detail=_sanitize_borg_stderr(str(exc), passphrase_file=passphrase_file),
                            remediation="Verify permissions and path of backups.borg_repos passphrase_file.",
                            source="borg",
                        )
                    )
                    borg_meta.append(
                        {
                            "name": name,
                            "repo": repo,
                            "status": "error",
                            "age_hours": None,
                            "archive_name": "",
                            "short_id": "",
                        }
                    )
                    continue

        cmd = [borg_bin, "list", "--json", "--last", "1", repo]
        res = _run_borg_cmd(cmd, env=env, timeout=15)
        if res.returncode != 0:
            err_msg = _sanitize_borg_stderr(
                res.stderr,
                passphrase_file=passphrase_file,
                passphrase=passphrase_secret,
                timed_out=res.timed_out,
            )
            findings.append(
                Finding(
                    id=f"backups:borg:error:{safe_id}",
                    category="backups",
                    severity=Severity.MEDIUM,
                    title=f"Unable to read Borg archives for '{name}'",
                    detail=err_msg or f"borg exited with code {res.returncode}.",
                    remediation="Verify repository permissions, lock status, or passphrase_file / BORG_PASSPHRASE configuration.",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "error",
                    "age_hours": None,
                    "archive_name": "",
                    "short_id": "",
                }
            )
            continue

        arch_info = _parse_borg_list(res.stdout, now_ts=now_ts)
        count = arch_info["count"]
        age_hours = arch_info["age_hours"]
        archive_name = arch_info["archive_name"]
        short_id = arch_info["short_id"]

        if count == 0 or age_hours is None:
            findings.append(
                Finding(
                    id=f"backups:borg:empty:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"No Borg archives found in '{name}'",
                    detail=f"Borg repository '{repo}' returned no archives.",
                    remediation="Check the Borg backup schedule and run a backup job.",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "empty",
                    "age_hours": None,
                    "archive_name": "",
                    "short_id": "",
                }
            )
        elif age_hours > max_age_h:
            findings.append(
                Finding(
                    id=f"backups:borg:stale:{safe_id}",
                    category="backups",
                    severity=Severity.HIGH,
                    title=f"Borg repo '{name}' is stale ({age_hours}h > {max_age_h}h)",
                    detail=f"Latest archive '{archive_name}' ({short_id}) is {age_hours}h old.",
                    remediation="Check Borg backup job logs.",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "stale",
                    "age_hours": age_hours,
                    "archive_name": archive_name,
                    "short_id": short_id,
                }
            )
        else:
            findings.append(
                Finding(
                    id=f"backups:borg:ok:{safe_id}",
                    category="backups",
                    severity=Severity.INFO,
                    title=f"Borg repo '{name}' is fresh ({age_hours}h old, archive {archive_name or short_id})",
                    detail=f"Latest archive '{archive_name}' ({short_id}) is {age_hours}h old.",
                    remediation="",
                    source="borg",
                )
            )
            borg_meta.append(
                {
                    "name": name,
                    "repo": repo,
                    "status": "fresh",
                    "age_hours": age_hours,
                    "archive_name": archive_name,
                    "short_id": short_id,
                }
            )

    return borg_meta


def run_check(config: dict) -> CheckResult:
    """Verify age and presence of local backup files/directories, Restic repos, and Borg repos defined in config."""
    backups_cfg = config.get("backups", {}) or {}
    targets = backups_cfg.get("targets", []) or []
    restic_repos = backups_cfg.get("restic_repos", []) or []
    borg_repos = backups_cfg.get("borg_repos", []) or []

    if not targets and not restic_repos and not borg_repos:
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
            metadata={
                "targets_count": 0,
                "restic_count": 0,
                "restic_repos": [],
                "borg_count": 0,
                "borg_repos": [],
            },
        )

    findings: list[Finding] = []
    now_ts = datetime.now(timezone.utc).timestamp()

    if targets:
        _audit_local_targets(targets, findings, now_ts)

    restic_meta: list[dict] = []
    if restic_repos:
        restic_meta = _audit_restic_repos(restic_repos, findings, now_ts)

    borg_meta: list[dict] = []
    if borg_repos:
        borg_meta = _audit_borg_repos(borg_repos, findings, now_ts)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    alert_count = sum(1 for f in findings if f.severity != Severity.INFO)

    tools = ["os.walk/stat"]
    summary_parts = [f"{len(targets)} target(s)"]
    if restic_repos:
        tools.append("restic")
        summary_parts.append(f"{len(restic_repos)} Restic repo(s)")
    if borg_repos:
        tools.append("borg")
        summary_parts.append(f"{len(borg_repos)} Borg repo(s)")

    tool_used = " + ".join(tools)
    if len(summary_parts) == 1:
        summary = f"{summary_parts[0]} checked, {alert_count} alert(s)"
    elif len(summary_parts) == 2:
        summary = f"{summary_parts[0]} and {summary_parts[1]} checked, {alert_count} alert(s)"
    else:
        summary = f"{', '.join(summary_parts[:-1])}, and {summary_parts[-1]} checked, {alert_count} alert(s)"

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
            "borg_count": len(borg_repos),
            "borg_repos": borg_meta,
        },
    )
