"""Runtime & service health check: failed units, active IDS (CrowdSec/Fail2ban/Defender), auth failures."""

from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which
from vision_core.win_trust import (
    enumerate_windows_processes,
    is_suspicious_exec_path,
    is_windows_system_path,
    verify_file_signature,
)


def _safe_id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_")[:48] or "item"


def _check_linux_runtime() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}

    if which("systemctl"):
        tools.append("systemctl")
        res = run_cmd(["systemctl", "--failed", "--no-legend", "--plain"], timeout=10)
        if res.returncode == 0:
            failed = [line.split()[0] for line in res.stdout.splitlines() if line.strip()]
            meta["failed_units"] = failed
            if failed:
                findings.append(
                    Finding(
                        id="runtime:systemd:failed-units",
                        category="runtime",
                        severity=Severity.HIGH,
                        title=f"{len(failed)} failed systemd unit(s)",
                        detail=", ".join(failed[:10]),
                        remediation="Inspect with: systemctl status <unit> && journalctl -xeu <unit>",
                        source="systemctl --failed",
                    )
                )

    ids_detected = False
    if which("cscli"):
        ids_detected = True
        tools.append("cscli")
        res = run_cmd(["cscli", "decisions", "list", "-o", "json"], timeout=10)
        if res.returncode == 0 and res.stdout.strip() not in {"", "null"}:
            try:
                decisions = json.loads(res.stdout) or []
                meta["crowdsec_decisions"] = len(decisions)
            except json.JSONDecodeError:
                pass
    elif which("fail2ban-client"):
        ids_detected = True
        tools.append("fail2ban")

    if not ids_detected:
        findings.append(
            Finding(
                id="runtime:ids:missing",
                category="runtime",
                severity=Severity.INFO,
                title="No active IDS detected (CrowdSec / Fail2ban)",
                detail="Neither cscli nor fail2ban-client was found on PATH.",
                remediation="Consider CrowdSec or Fail2ban if SSH/HTTP is publicly exposed.",
                source="runtime",
            )
        )

    # Lightweight SSH brute-force indicator from journalctl or auth.log
    ssh_failures = 0
    if which("journalctl"):
        res = run_cmd(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager"], timeout=10)
        if res.returncode == 0:
            ssh_failures = sum(1 for ln in res.stdout.splitlines() if "Failed password" in ln or "Invalid user" in ln)
    elif Path("/var/log/auth.log").is_file():
        try:
            with Path("/var/log/auth.log").open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    if "Failed password" in ln or "Invalid user" in ln:
                        ssh_failures += 1
        except OSError:
            pass

    if ssh_failures >= 50:
        findings.append(
            Finding(
                id="runtime:ssh:bruteforce-24h",
                category="runtime",
                severity=Severity.MEDIUM,
                title=f"{ssh_failures} failed SSH login attempt(s) detected",
                detail="High volume of authentication failures in recent logs.",
                remediation="Verify CrowdSec/Fail2ban and disable PasswordAuthentication.",
                source="journalctl/auth.log",
            )
        )
    meta["ssh_failures_recent"] = ssh_failures

    # Visibility for auditd and optional ClamAV daemon
    if which("systemctl"):
        ares = run_cmd(["systemctl", "is-active", "auditd"], timeout=5)
        if not ares.not_found:
            meta["auditd_active"] = (ares.returncode == 0 and ares.stdout.strip().lower() == "active")
    if which("clamd") or which("clamscan"):
        meta["clamav_installed"] = True

    # Inspect live /proc/*/exe paths for processes executing from /tmp, /dev/shm, or deleted temp binaries
    proc_root = Path("/proc")
    if proc_root.is_dir():
        proc_count = 0
        seen_paths: set[str] = set()
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            proc_count += 1
            try:
                target = os.readlink(entry / "exe")
            except OSError:
                continue
            if target in seen_paths:
                continue
            seen_paths.add(target)
            clean_target = target[:-10] if target.endswith(" (deleted)") else target
            susp, susp_reason = is_suspicious_exec_path(clean_target)
            if susp:
                findings.append(
                    Finding(
                        id=f"runtime:linux:proc-tmp:{_safe_id(Path(clean_target).name)}",
                        category="runtime",
                        severity=Severity.HIGH,
                        title=f"Process running from transient directory ({susp_reason}): {Path(clean_target).name}",
                        detail=f"PID {entry.name} -> {target}",
                        remediation="Investigate and terminate processes executing from world-writable temp or shared-memory directories.",
                        source="/proc/exe",
                    )
                )
            elif target.endswith(" (deleted)") and clean_target.startswith("/home/"):
                findings.append(
                    Finding(
                        id=f"runtime:linux:proc-deleted:{_safe_id(Path(clean_target).name)}",
                        category="runtime",
                        severity=Severity.MEDIUM,
                        title=f"Process executing deleted binary under /home: {Path(clean_target).name}",
                        detail=f"PID {entry.name} -> {target}",
                        remediation="Restart legitimate updated services or investigate why a running user binary was unlinked from disk.",
                        source="/proc/exe",
                    )
                )
        if proc_count:
            meta["total_processes"] = proc_count
            tools.append("/proc")

    return findings, " + ".join(tools) or "linux-proc", meta


def _check_windows_runtime() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}

    # 0. Live running processes & WinVerifyTrust offline Authenticode signatures (via Win32 API)
    all_procs = enumerate_windows_processes()
    if all_procs:
        tools.append("Toolhelp32 + WinVerifyTrust")
        meta["total_processes"] = len(all_procs)
        sig_cache: dict[str, str] = {}
        third_party_procs: list[dict] = []
        seen_exe_paths: set[str] = set()
        unsigned_count = 0

        for proc in all_procs:
            ppath = str(proc.get("path") or "").strip()
            pname = str(proc.get("name") or "").strip()
            if not ppath or is_windows_system_path(ppath):
                continue
            pkey = ppath.lower()
            if pkey in seen_exe_paths:
                continue
            seen_exe_paths.add(pkey)

            sig = verify_file_signature(ppath, sig_cache)
            susp, susp_reason = is_suspicious_exec_path(ppath)
            third_party_procs.append(
                {"pid": proc["pid"], "name": pname, "path": ppath, "signature": sig}
            )
            sp = _safe_id(f"{pname}_{ppath[-20:]}")
            if sig == "Tampered":
                unsigned_count += 1
                findings.append(
                    Finding(
                        id=f"runtime:proc:tampered:{sp}",
                        category="runtime",
                        severity=Severity.CRITICAL,
                        title=f"Running process '{pname}' has an INVALID/TAMPERED digital signature",
                        detail=f"PID {proc['pid']} | Path: {ppath}",
                        remediation=f"Terminate process '{pname}' (PID {proc['pid']}) immediately and scan '{ppath}' for tampering/malware.",
                        source="WinVerifyTrust",
                    )
                )
            elif susp:
                if sig != "Signed":
                    unsigned_count += 1
                findings.append(
                    Finding(
                        id=f"runtime:proc:suspicious-path:{sp}",
                        category="runtime",
                        severity=Severity.CRITICAL if sig != "Signed" else Severity.HIGH,
                        title=f"Running process '{pname}' executing from {susp_reason}",
                        detail=f"PID {proc['pid']} | Path: {ppath} | Signature: {sig}",
                        remediation=f"Investigate and terminate '{pname}' if unauthorized, as it is executing from a transient folder ({ppath}).",
                        source="Toolhelp32",
                    )
                )
            elif sig in {"Unsigned", "Untrusted"}:
                unsigned_count += 1
                findings.append(
                    Finding(
                        id=f"runtime:proc:unsigned:{sp}",
                        category="runtime",
                        severity=Severity.LOW,
                        title=f"Unsigned non-OS process running: {pname}",
                        detail=f"PID {proc['pid']} | Path: {ppath} | Signature: {sig}",
                        remediation=f"Confirm '{pname}' ({ppath}) is a trusted application or developer tool; terminate and scan if unrecognized.",
                        source="WinVerifyTrust",
                    )
                )

        third_party_procs.sort(key=lambda item: (item["signature"] == "Signed", item["name"].lower()))
        meta["running_third_party_procs"] = third_party_procs[:100]
        meta["unsigned_procs_count"] = unsigned_count

    ps_exe = which("powershell") or which("pwsh")
    if not ps_exe:
        return findings, " + ".join(tools) or "none", meta

    # 1. Windows Defender status
    tools.append("Defender")
    ps_def = (
        "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureAge "
        "| ConvertTo-Json -Compress"
    )
    res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_def], timeout=15)
    if res.returncode == 0 and res.stdout.strip():
        try:
            data = json.loads(res.stdout.strip())
            rt_enabled = data.get("RealTimeProtectionEnabled", True)
            sig_age = data.get("AntivirusSignatureAge")
            meta["defender_realtime"] = rt_enabled
            meta["defender_sig_age_days"] = sig_age
            if rt_enabled is False:
                findings.append(
                    Finding(
                        id="runtime:windows:defender-off",
                        category="runtime",
                        severity=Severity.HIGH,
                        title="Windows Defender real-time protection is disabled",
                        detail="RealTimeProtectionEnabled = false.",
                        remediation="Check Windows Security or verify another active EDR.",
                        source="Get-MpComputerStatus",
                    )
                )
            if isinstance(sig_age, int) and sig_age > 7:
                findings.append(
                    Finding(
                        id="runtime:windows:defender-stale-sigs",
                        category="runtime",
                        severity=Severity.MEDIUM,
                        title=f"Defender signatures are {sig_age} days old",
                        detail="Antivirus definitions have not been updated recently.",
                        remediation="Run Update-MpSignature or check Windows Update.",
                        source="Get-MpComputerStatus",
                    )
                )
        except json.JSONDecodeError:
            pass

    # 2. Failed logons (Event ID 4625 in last 24h) - requires elevation on Windows
    tools.append("SecurityEventLog")
    ps_ev = (
        "$since=(Get-Date).AddHours(-24); "
        "(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$since} -ErrorAction Stop | Measure-Object).Count"
    )
    ev_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_ev], timeout=15)
    if ev_res.returncode == 0 and ev_res.stdout.strip().isdigit():
        count = int(ev_res.stdout.strip())
        meta["failed_logons_24h"] = count
        if count >= 20:
            findings.append(
                Finding(
                    id="runtime:windows:failed-logons-24h",
                    category="runtime",
                    severity=Severity.MEDIUM,
                    title=f"{count} failed logon(s) (Event 4625) in the last 24h",
                    detail="Failed authentication activity recorded in the Security log.",
                    remediation="Inspect Event Viewer -> Security (Event ID 4625).",
                    source="Get-WinEvent 4625",
                )
            )
    else:
        findings.append(
            Finding(
                id="runtime:windows:eventlog-unprivileged",
                category="runtime",
                severity=Severity.INFO,
                title="Security log (Event 4625) unreadable without Administrator rights",
                detail="Running unprivileged; Security Event Log audit skipped.",
                remediation="Run the scheduled task as SYSTEM/Administrator to audit Event ID 4625.",
                source="Get-WinEvent 4625",
            )
        )

    # 3. Stopped Automatic (non-delayed) Windows services
    ps_svc = (
        "Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State!='Running'\" -ErrorAction Stop | "
        "Where-Object { -not $_.DelayedAutoStart } | Select-Object -ExpandProperty Name | ConvertTo-Json -Compress"
    )
    svc_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_svc], timeout=12)
    if svc_res.returncode == 0 and svc_res.stdout.strip():
        tools.append("Win32_Service")
        ignored_transient = {
            "sppsvc",
            "gupdate",
            "edgeupdate",
            "MapsBroker",
            "WbioSrvc",
            "RemoteRegistry",
            "WaaSMedicSvc",
            "cbdhsvc",
        }
        try:
            raw_svcs = json.loads(svc_res.stdout.strip())
            svc_list = raw_svcs if isinstance(raw_svcs, list) else [raw_svcs]
            stopped = sorted(
                str(s) for s in svc_list if s and str(s) not in ignored_transient and not str(s).startswith("cbdhsvc_")
            )
            meta["stopped_auto_services"] = stopped
            if stopped:
                findings.append(
                    Finding(
                        id="runtime:windows:stopped-auto-services",
                        category="runtime",
                        severity=Severity.MEDIUM,
                        title=f"{len(stopped)} stopped Automatic Windows service(s)",
                        detail=", ".join(stopped[:10]),
                        remediation="Inspect stopped services via Get-Service or services.msc.",
                        source="Win32_Service",
                    )
                )
        except json.JSONDecodeError:
            pass

    return findings, " + ".join(tools), meta


def _check_macos_runtime() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}

    xp_paths = [
        Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"),
        Path("/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"),
    ]
    xp_found = False
    for xp in xp_paths:
        if xp.is_file():
            xp_found = True
            tools.append("XProtect")
            try:
                pdata = plistlib.loads(xp.read_bytes())
                ver = str(pdata.get("CFBundleShortVersionString") or pdata.get("CFBundleVersion") or "present")
                meta["xprotect_version"] = ver
            except (OSError, plistlib.InvalidFileException):
                meta["xprotect_version"] = "present"
            break

    if not xp_found:
        findings.append(
            Finding(
                id="runtime:macos:xprotect-missing",
                category="runtime",
                severity=Severity.MEDIUM,
                title="XProtect bundle not found in standard macOS paths",
                detail="Unable to locate XProtect Info.plist to verify built-in malware definitions.",
                remediation="Run softwareupdate --background-critical or verify macOS security data updates.",
                source="XProtect",
            )
        )

    if which("launchctl"):
        tools.append("launchctl")
        res = run_cmd(["launchctl", "list"], timeout=10)
        if res.returncode == 0 and res.stdout:
            lines = [ln for ln in res.stdout.splitlines()[1:] if ln.strip()]
            meta["launchctl_count"] = len(lines)

    return findings, " + ".join(tools) or "macos-proc", meta


def run_check(config: dict) -> CheckResult:
    """Check service health, endpoint protection / IDS, and authentication failure spikes."""
    _ = config
    if os.name == "nt":
        findings, tool_used, meta = _check_windows_runtime()
    elif sys.platform == "darwin":
        findings, tool_used, meta = _check_macos_runtime()
    else:
        findings, tool_used, meta = _check_linux_runtime()

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    if findings:
        summary = "; ".join(f.title for f in findings[:2])
    else:
        summary = "Runtime services and protections nominal"

    return CheckResult(
        name="runtime",
        category="runtime",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata=meta,
    )
