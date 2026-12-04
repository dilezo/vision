"""Local storage & memory health check: RAM/Swap pressure, Linux inodes, OOM killer, RAID/ZFS/Disks."""

from __future__ import annotations

import ctypes
import json
import os
import re
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _windows_ram_stats() -> dict | None:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return None
    total_gb = round(stat.ullTotalPhys / (1024**3), 1)
    avail_gb = round(stat.ullAvailPhys / (1024**3), 1)
    return {
        "used_percent": float(stat.dwMemoryLoad),
        "total_gb": total_gb,
        "avail_gb": avail_gb,
    }


def _linux_ram_stats() -> dict | None:
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    vals: dict[str, int] = {}
    for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(":")
        if len(parts) == 2:
            num = parts[1].strip().split()[0]
            if num.isdigit():
                vals[parts[0]] = int(num)
    total_kb = vals.get("MemTotal", 0)
    avail_kb = vals.get("MemAvailable", vals.get("MemFree", 0))
    if total_kb <= 0:
        return None
    used_pct = round(((total_kb - avail_kb) / total_kb) * 100.0, 1)
    swap_total = vals.get("SwapTotal", 0)
    swap_free = vals.get("SwapFree", 0)
    swap_pct = round(((swap_total - swap_free) / swap_total) * 100.0, 1) if swap_total > 0 else 0.0
    return {
        "used_percent": used_pct,
        "total_gb": round(total_kb / (1024**2), 1),
        "avail_gb": round(avail_kb / (1024**2), 1),
        "swap_used_percent": swap_pct,
    }


def _check_linux_storage(sys_cfg: dict) -> tuple[list[Finding], list[str], dict]:
    findings: list[Finding] = []
    tools: list[str] = ["/proc/meminfo"]
    meta: dict = {}

    inode_warn = float(sys_cfg.get("inode_warn_percent", 85))
    inode_crit = float(sys_cfg.get("inode_crit_percent", 95))

    if hasattr(os, "statvfs"):
        tools.append("statvfs")
        try:
            st = os.statvfs("/")
            if st.f_files > 0:
                used_inodes = st.f_files - st.f_ffree
                inode_pct = round((used_inodes / st.f_files) * 100.0, 1)
                meta["root_inode_used_percent"] = inode_pct
                if inode_pct >= inode_crit:
                    findings.append(
                        Finding(
                            id="storage:inodes:root:crit",
                            category="storage",
                            severity=Severity.CRITICAL,
                            title=f"Root (/) inodes nearly exhausted ({inode_pct}%)",
                            detail=f"Free inodes: {st.f_ffree} / {st.f_files}",
                            remediation="Find directories with millions of small files (/var/spool, /tmp, caches).",
                            source="statvfs",
                        )
                    )
                elif inode_pct >= inode_warn:
                    findings.append(
                        Finding(
                            id="storage:inodes:root:warn",
                            category="storage",
                            severity=Severity.HIGH,
                            title=f"Root (/) inode usage high ({inode_pct}%)",
                            detail=f"Free inodes: {st.f_ffree} / {st.f_files}",
                            remediation="Inspect inode usage (find / -xdev -printf '%h\\n' | sort | uniq -c).",
                            source="statvfs",
                        )
                    )
        except OSError:
            pass

    # Linux OOM Killer detection (last 24h)
    oom_count = 0
    if which("journalctl"):
        tools.append("journalctl-oom")
        res = run_cmd(["journalctl", "-k", "--since", "24 hours ago", "--no-pager"], timeout=10)
        if res.returncode == 0:
            oom_count = sum(1 for ln in res.stdout.splitlines() if "Out of memory: Killed process" in ln)
    elif which("dmesg"):
        tools.append("dmesg-oom")
        res = run_cmd(["dmesg"], timeout=10)
        if res.returncode == 0:
            oom_count = sum(1 for ln in res.stdout.splitlines() if "Out of memory: Killed process" in ln)
    meta["oom_kills_recent"] = oom_count
    if oom_count > 0:
        findings.append(
            Finding(
                id="storage:oom:killed-process",
                category="storage",
                severity=Severity.HIGH,
                title=f"OOM Killer triggered ({oom_count} recent event(s))",
                detail="The kernel terminated one or more processes due to memory exhaustion.",
                remediation="Inspect journalctl -k and adjust RAM or Docker memory limits.",
                source="kernel-log",
            )
        )

    # Software RAID (/proc/mdstat)
    mdstat = Path("/proc/mdstat")
    if mdstat.is_file():
        tools.append("mdstat")
        txt = mdstat.read_text(encoding="utf-8", errors="replace")
        if re.search(r"\[[U_]*_[U_]*\]", txt):
            findings.append(
                Finding(
                    id="storage:raid:mdstat-degraded",
                    category="storage",
                    severity=Severity.CRITICAL,
                    title="mdadm software RAID degraded",
                    detail="One or more drives are missing in /proc/mdstat.",
                    remediation="Check cat /proc/mdstat and mdadm --detail.",
                    source="/proc/mdstat",
                )
            )

    # ZFS pool health
    if which("zpool"):
        tools.append("zpool")
        zres = run_cmd(["zpool", "status", "-x"], timeout=10)
        if zres.returncode == 0 and "all pools are healthy" not in zres.stdout.lower():
            findings.append(
                Finding(
                    id="storage:zfs:unhealthy",
                    category="storage",
                    severity=Severity.CRITICAL,
                    title="ZFS pool unhealthy",
                    detail=zres.stdout.strip()[:250],
                    remediation="Run zpool status to identify the faulted drive.",
                    source="zpool status",
                )
            )

    # Linux CPU load average
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            cpus = os.cpu_count() or 1
            meta["loadavg_1m_5m_15m"] = [round(l1, 2), round(l5, 2), round(l15, 2)]
            meta["cpu_count"] = cpus
            if l15 > cpus * 1.5:
                findings.append(
                    Finding(
                        id="storage:cpu:high-load",
                        category="storage",
                        severity=Severity.HIGH,
                        title=f"High CPU load average (15m: {l15:.2f} on {cpus} vCPU)",
                        detail=f"Load average: {l1:.2f} (1m), {l5:.2f} (5m), {l15:.2f} (15m)",
                        remediation="Inspect top/htop to identify runaway or cryptomining processes.",
                        source="os.getloadavg",
                    )
                )
        except OSError:
            pass

    # Linux S.M.A.R.T. disk health (smartctl)
    if which("smartctl"):
        tools.append("smartctl")
        scan = run_cmd(["smartctl", "--scan-open"], timeout=10)
        if scan.returncode == 0:
            smart_devices = []
            for line in scan.stdout.splitlines():
                dev = line.split("#", 1)[0].strip().split()[0] if line.strip() and not line.strip().startswith("#") else ""
                if not dev:
                    continue
                smart_devices.append(dev)
                hres = run_cmd(["smartctl", "-H", dev], timeout=10)
                out_up = hres.stdout.upper()
                # smartctl bit 3 (value 8) or explicit FAILED in health line indicates imminent failure
                if "FAILED" in out_up or (hres.returncode & 8):
                    safe_dev = re.sub(r"[^a-zA-Z0-9_-]+", "_", dev)
                    findings.append(
                        Finding(
                            id=f"storage:smart:{safe_dev}:failed",
                            category="storage",
                            severity=Severity.CRITICAL,
                            title=f"S.M.A.R.T. health FAILED on {dev}",
                            detail=hres.stdout.strip()[:250],
                            remediation=f"Back up data immediately and replace disk {dev}.",
                            source="smartctl -H",
                        )
                    )
            meta["smart_devices_checked"] = smart_devices

    return findings, tools, meta


def _check_windows_disks() -> tuple[list[Finding], list[str], dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}
    ps_exe = which("powershell") or which("pwsh")
    if not ps_exe:
        return findings, tools, meta

    res = run_cmd(
        [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-PhysicalDisk | Select-Object FriendlyName, HealthStatus, OperationalStatus | ConvertTo-Json -Compress",
        ],
        timeout=12,
    )
    if res.returncode == 0 and res.stdout.strip():
        tools.append("Get-PhysicalDisk")
        try:
            raw = json.loads(res.stdout.strip())
            disks = raw if isinstance(raw, list) else [raw]
            meta["physical_disks"] = disks
            for d in disks:
                health = str(d.get("HealthStatus", ""))
                name = str(d.get("FriendlyName", "Disk"))
                if health and health.lower() != "healthy":
                    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", name)
                    findings.append(
                        Finding(
                            id=f"storage:disk:{safe_name}:unhealthy",
                            category="storage",
                            severity=Severity.CRITICAL,
                            title=f"Physical disk '{name}' is {health}",
                            detail=f"OperationalStatus: {d.get('OperationalStatus', '?')}",
                            remediation="Check SMART/hardware health and back up immediately.",
                            source="Get-PhysicalDisk",
                        )
                    )
        except json.JSONDecodeError:
            pass
    return findings, tools, meta


def _parse_macos_vm_stat(vm_out: str, total_bytes: int) -> dict | None:
    """Parse macOS vm_stat output and hw.memsize into memory utilization metrics."""
    if total_bytes <= 0 or not vm_out:
        return None
    ps_match = re.search(r"page size of (\d+) bytes", vm_out, re.IGNORECASE)
    page_size = int(ps_match.group(1)) if ps_match else 16384

    pages: dict[str, int] = {}
    for line in vm_out.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        num_str = v.strip().rstrip(".")
        if num_str.isdigit():
            pages[k.strip().lower()] = int(num_str)

    free_pages = pages.get("pages free", 0) + pages.get("pages inactive", 0) + pages.get("pages speculative", 0)
    avail_bytes = min(total_bytes, free_pages * page_size)
    used_pct = round(((total_bytes - avail_bytes) / total_bytes) * 100.0, 1)
    return {
        "used_percent": max(0.0, min(100.0, used_pct)),
        "total_gb": round(total_bytes / (1024**3), 1),
        "avail_gb": round(avail_bytes / (1024**3), 1),
    }


def _macos_ram_stats() -> dict | None:
    res_mem = run_cmd(["sysctl", "-n", "hw.memsize"], timeout=5)
    res_vm = run_cmd(["vm_stat"], timeout=5)
    if res_mem.returncode != 0 or res_vm.returncode != 0:
        return None
    try:
        total_bytes = int(res_mem.stdout.strip())
    except ValueError:
        return None
    return _parse_macos_vm_stat(res_vm.stdout, total_bytes)


def _check_macos_storage(sys_cfg: dict) -> tuple[list[Finding], list[str], dict]:
    findings: list[Finding] = []
    tools: list[str] = ["vm_stat"]
    meta: dict = {}

    inode_warn = float(sys_cfg.get("inode_warn_percent", 85))
    inode_crit = float(sys_cfg.get("inode_crit_percent", 95))

    if hasattr(os, "statvfs"):
        tools.append("statvfs")
        try:
            st = os.statvfs("/")
            if st.f_files > 0:
                used_inodes = st.f_files - st.f_ffree
                inode_pct = round((used_inodes / st.f_files) * 100.0, 1)
                meta["root_inode_percent"] = inode_pct
                if inode_pct >= inode_crit:
                    findings.append(
                        Finding(
                            id="storage:inode:root:crit",
                            category="storage",
                            severity=Severity.CRITICAL,
                            title=f"Root inode usage critical ({inode_pct}%)",
                            detail=f"Used {used_inodes}/{st.f_files} inodes on /.",
                            remediation="Clean up directories containing massive numbers of small files.",
                            source="os.statvfs",
                        )
                    )
                elif inode_pct >= inode_warn:
                    findings.append(
                        Finding(
                            id="storage:inode:root:warn",
                            category="storage",
                            severity=Severity.HIGH,
                            title=f"Root inode usage high ({inode_pct}%)",
                            detail=f"Used {used_inodes}/{st.f_files} inodes on /.",
                            remediation="Identify directories with high small-file counts.",
                            source="os.statvfs",
                        )
                    )
        except OSError:
            pass

    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            cpus = os.cpu_count() or 1
            meta["load_avg"] = {"1m": round(l1, 2), "5m": round(l5, 2), "15m": round(l15, 2), "cpus": cpus}
            if l15 > cpus * 1.5 and l15 > 2.0:
                findings.append(
                    Finding(
                        id="storage:cpu:load-high",
                        category="storage",
                        severity=Severity.MEDIUM,
                        title=f"Sustained high CPU load (15m={l15:.2f} for {cpus} vCPU)",
                        detail=f"Load average: {l1:.2f} / {l5:.2f} / {l15:.2f}",
                        remediation="Identify CPU-intensive processes with top or Activity Monitor.",
                        source="getloadavg",
                    )
                )
        except OSError:
            pass

    if which("diskutil"):
        tools.append("diskutil")
        dres = run_cmd(["diskutil", "info", "/"], timeout=10)
        if dres.returncode == 0 and dres.stdout:
            for line in dres.stdout.splitlines():
                if "smart status:" in line.lower():
                    smart_val = line.split(":", 1)[1].strip()
                    meta["macos_smart_status"] = smart_val
                    if "failing" in smart_val.lower():
                        findings.append(
                            Finding(
                                id="storage:smart:macos-failing",
                                category="storage",
                                severity=Severity.CRITICAL,
                                title=f"macOS root disk S.M.A.R.T. failure: {smart_val}",
                                detail=line.strip(),
                                remediation="Back up data immediately and replace the failing Apple SSD/drive.",
                                source="diskutil",
                            )
                        )
                    break

    return findings, tools, meta


def run_check(config: dict) -> CheckResult:
    """Check local RAM/Swap pressure, Linux/macOS inodes, and local RAID/ZFS/Disk health."""
    sys_cfg = config.get("system", {})
    ram_warn = float(sys_cfg.get("ram_warn_percent", 90))

    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}

    if os.name == "nt":
        ram = _windows_ram_stats()
        tools.append("GlobalMemoryStatusEx")
        extra_findings, extra_tools, extra_meta = _check_windows_disks()
    elif sys.platform == "darwin":
        ram = _macos_ram_stats()
        extra_findings, extra_tools, extra_meta = _check_macos_storage(sys_cfg)
    else:
        ram = _linux_ram_stats()
        extra_findings, extra_tools, extra_meta = _check_linux_storage(sys_cfg)

    findings.extend(extra_findings)
    tools.extend(extra_tools)
    meta.update(extra_meta)

    ram_txt = "RAM n/a"
    if ram:
        meta["ram"] = ram
        ram_txt = f"RAM {ram['used_percent']}% ({ram['avail_gb']} GB free / {ram['total_gb']} GB)"
        if ram["used_percent"] >= ram_warn:
            findings.append(
                Finding(
                    id="storage:ram:high",
                    category="storage",
                    severity=Severity.HIGH,
                    title=f"High memory pressure ({ram['used_percent']}%)",
                    detail=f"Available memory: {ram['avail_gb']} GB / {ram['total_gb']} GB",
                    remediation="Identify top memory consumers and review host RAM sizing.",
                    source="os-memory",
                )
            )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    inode_txt = f" | Inodes /: {meta['root_inode_used_percent']}%" if "root_inode_used_percent" in meta else ""
    summary = f"{ram_txt}{inode_txt}"

    return CheckResult(
        name="storage",
        category="storage",
        status=status,
        summary=summary,
        tool_used=" + ".join(tools) or "stdlib",
        available=True,
        findings=findings,
        metadata=meta,
    )
