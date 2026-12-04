"""System health check: OS metadata, disk utilization, and reboot-required status."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from datetime import date
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


_LINUX_EOL_DATES: dict[str, dict[str, str]] = {
    "debian": {"10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30"},
    "ubuntu": {"18.04": "2023-05-31", "20.04": "2025-05-31", "22.04": "2027-04-30", "24.04": "2029-05-31"},
    "alpine": {"3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01", "3.20": "2026-04-01"},
    "rocky": {"8": "2029-05-31", "9": "2032-05-31"},
    "almalinux": {"8": "2029-05-31", "9": "2032-05-31"},
}

_MACOS_EOL_DATES: dict[str, str] = {
    "12": "2024-09-30",
    "13": "2025-11-30",
    "14": "2026-11-30",
}


def _check_os_eol() -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    meta: dict = {}
    today = date.today()

    if os.name == "nt":
        win_ver = sys.getwindowsversion()
        meta["windows_build"] = win_ver.build
        if win_ver.build < 19045:
            findings.append(
                Finding(
                    id="system:os:eol",
                    category="system",
                    severity=Severity.HIGH,
                    title=f"Windows build {win_ver.build} has reached End-Of-Life",
                    detail="Builds older than Windows 10 22H2 (19045) no longer receive security updates.",
                    remediation="Upgrade to a supported Windows 10/11 or Windows Server release.",
                    source="sys.getwindowsversion",
                )
            )
        elif win_ver.build == 19045 and today > date(2025, 10, 14):
            findings.append(
                Finding(
                    id="system:os:win10-eol",
                    category="system",
                    severity=Severity.MEDIUM,
                    title="Windows 10 22H2 (build 19045) standard support ended (Oct 2025)",
                    detail="Unless covered by ESU/LTSC, standard security updates have ended.",
                    remediation="Verify ESU coverage or plan migration to Windows 11 / Server 2022+.",
                    source="sys.getwindowsversion",
                )
            )
        return findings, meta

    if sys.platform == "darwin":
        res = run_cmd(["sw_vers", "-productVersion"], timeout=5)
        ver = res.stdout.strip() if res.returncode == 0 else platform.mac_ver()[0]
        if ver:
            meta["os_id"] = "macos"
            meta["os_version_id"] = ver
            major = ver.split(".", 1)[0]
            eol_str = _MACOS_EOL_DATES.get(major)
            if eol_str:
                meta["os_eol_date"] = eol_str
                if today > date.fromisoformat(eol_str):
                    findings.append(
                        Finding(
                            id="system:os:eol",
                            category="system",
                            severity=Severity.HIGH,
                            title=f"macOS {ver} reached End-Of-Life on {eol_str}",
                            detail="This macOS release no longer receives Apple security updates.",
                            remediation="Upgrade macOS to a supported release via System Settings -> Software Update.",
                            source="sw_vers",
                        )
                    )
        return findings, meta

    os_release = Path("/etc/os-release")
    if os_release.is_file():
        kv: dict[str, str] = {}
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip().strip('"')
        distro = kv.get("ID", "").lower()
        ver = kv.get("VERSION_ID", "")
        meta["os_id"] = distro
        meta["os_version_id"] = ver
        eol_str = _LINUX_EOL_DATES.get(distro, {}).get(ver)
        if not eol_str and distro in {"rocky", "almalinux"} and "." in ver:
            eol_str = _LINUX_EOL_DATES.get(distro, {}).get(ver.split(".", 1)[0])
        if eol_str:
            meta["os_eol_date"] = eol_str
            eol_date = date.fromisoformat(eol_str)
            if today > eol_date:
                findings.append(
                    Finding(
                        id="system:os:eol",
                        category="system",
                        severity=Severity.HIGH,
                        title=f"OS {distro} {ver} reached End-Of-Life on {eol_str}",
                        detail="This OS release no longer receives standard upstream security patches.",
                        remediation="Plan an in-place upgrade or migration to a supported LTS release.",
                        source="/etc/os-release",
                    )
                )
    return findings, meta


def _check_ntp_sync() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}

    if os.name == "nt":
        res = run_cmd(["w32tm", "/query", "/status"], timeout=8)
        if res.returncode == 0 and res.stdout.strip():
            out_low = res.stdout.lower()
            meta["ntp_source"] = "w32tm"
            if "local cmos clock" in out_low or "horloge cmos locale" in out_low:
                findings.append(
                    Finding(
                        id="system:ntp:local-cmos",
                        category="system",
                        severity=Severity.INFO,
                        title="Windows clock synced to local CMOS (no NTP source)",
                        detail="w32tm reports 'Local CMOS Clock'.",
                        remediation="Check w32tm /resync or NTP connectivity if domain-joined.",
                        source="w32tm",
                    )
                )
            return findings, "w32tm", meta
        return findings, "none", meta

    if sys.platform == "darwin":
        res = run_cmd(["pgrep", "-x", "timed"], timeout=5)
        if res.returncode == 0:
            meta["ntp_synchronized"] = True
            return findings, "timed", meta
        if not res.not_found:
            meta["ntp_synchronized"] = False
            findings.append(
                Finding(
                    id="system:ntp:macos-timed-stopped",
                    category="system",
                    severity=Severity.MEDIUM,
                    title="macOS time sync daemon (timed) is not running",
                    detail="pgrep -x timed did not find an active time synchronization daemon.",
                    remediation="Enable 'Set time and date automatically' in System Settings -> General -> Date & Time.",
                    source="pgrep",
                )
            )
            return findings, "pgrep", meta
        return findings, "none", meta

    if which("timedatectl"):
        res = run_cmd(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=8)
        if res.returncode == 0 and res.stdout.strip():
            synced = res.stdout.strip().lower() == "yes"
            meta["ntp_synchronized"] = synced
            if not synced:
                findings.append(
                    Finding(
                        id="system:ntp:unsynced",
                        category="system",
                        severity=Severity.MEDIUM,
                        title="Linux clock is not NTP-synchronized",
                        detail="timedatectl NTPSynchronized=no.",
                        remediation="Enable systemd-timesyncd or chrony (timedatectl set-ntp true).",
                        source="timedatectl",
                    )
                )
            return findings, "timedatectl", meta

    if which("chronyc"):
        res = run_cmd(["chronyc", "tracking"], timeout=8)
        if res.returncode != 0 or "not synchronised" in res.stdout.lower():
            findings.append(
                Finding(
                    id="system:ntp:chrony-unsynced",
                    category="system",
                    severity=Severity.MEDIUM,
                    title="Chrony is not synchronized",
                    detail=(res.stdout or res.stderr).strip()[:200],
                    remediation="Check /etc/chrony/chrony.conf configuration.",
                    source="chronyc",
                )
            )
        return findings, "chronyc", meta

    return findings, "none", meta


def _check_disks(warn_pct: float, crit_pct: float) -> tuple[list[Finding], list[dict]]:
    findings: list[Finding] = []
    disk_meta: list[dict] = []

    if os.name == "nt":
        import string
        roots = [f"{drive}:\\" for drive in string.ascii_uppercase if Path(f"{drive}:\\").exists()]
    else:
        roots = ["/"]

    for root in roots:
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        if usage.total == 0:
            continue
        used_pct = round((usage.used / usage.total) * 100.0, 1)
        free_gb = round(usage.free / (1024**3), 1)
        total_gb = round(usage.total / (1024**3), 1)
        disk_meta.append({"mount": root, "used_percent": used_pct, "free_gb": free_gb, "total_gb": total_gb})

        safe_id = root.replace(":", "").replace("\\", "").replace("/", "root") or "root"
        if used_pct >= crit_pct:
            findings.append(
                Finding(
                    id=f"system:disk:{safe_id}:crit",
                    category="system",
                    severity=Severity.CRITICAL,
                    title=f"Disk {root} nearly full ({used_pct}%)",
                    detail=f"Free: {free_gb} GB / {total_gb} GB",
                    remediation="Free disk space (logs, unused Docker images, temporary files).",
                    source="shutil.disk_usage",
                )
            )
        elif used_pct >= warn_pct:
            findings.append(
                Finding(
                    id=f"system:disk:{safe_id}:warn",
                    category="system",
                    severity=Severity.HIGH,
                    title=f"Disk {root} usage high ({used_pct}%)",
                    detail=f"Free: {free_gb} GB / {total_gb} GB",
                    remediation="Monitor disk growth and clean up stale files.",
                    source="shutil.disk_usage",
                )
            )
    return findings, disk_meta


def run_check(config: dict) -> CheckResult:
    """Inspect OS details, EOL status, NTP sync, and disk capacity."""
    sys_cfg = config.get("system", {})
    warn_pct = float(sys_cfg.get("disk_warn_percent", 85))
    crit_pct = float(sys_cfg.get("disk_crit_percent", 95))

    findings, disks = _check_disks(warn_pct, crit_pct)

    ntp_findings, ntp_tool, ntp_meta = _check_ntp_sync()
    findings.extend(ntp_findings)

    eol_findings, eol_meta = _check_os_eol()
    findings.extend(eol_findings)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    disk_summary = ", ".join(f"{d['mount']} {d['used_percent']}%" for d in disks[:3]) or "n/a"
    if sys.platform == "darwin":
        mac_ver = eol_meta.get("os_version_id") or platform.mac_ver()[0] or platform.release()
        os_label = f"macOS {mac_ver}"
    else:
        os_label = f"{platform.system()} {platform.release()}"
    summary = f"{os_label} | Disks: {disk_summary}"
    tool_used = "stdlib (platform, shutil)" + (f" + {ntp_tool}" if ntp_tool != "none" else "")

    return CheckResult(
        name="system",
        category="system",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata={
            "python_version": platform.python_version(),
            "disks": disks,
            **ntp_meta,
            **eol_meta,
        },
    )
