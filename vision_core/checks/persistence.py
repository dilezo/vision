"""Local persistence & privilege drift audit (deterministic hashes for --diff tracking)."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _short_hash(items: list[str]) -> str:
    payload = "\n".join(sorted(items)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:8]


def _check_linux_persistence() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}

    # 1. Non-root UID 0 accounts
    passwd = Path("/etc/passwd")
    if passwd.is_file():
        uid0 = []
        for line in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
                uid0.append(parts[0])
        if uid0:
            findings.append(
                Finding(
                    id="persistence:linux:uid0-extra",
                    category="persistence",
                    severity=Severity.CRITICAL,
                    title=f"Non-root account(s) with UID 0: {', '.join(uid0)}",
                    detail="An account other than root has full root privileges.",
                    remediation="Inspect /etc/passwd and remove or fix the account.",
                    source="/etc/passwd",
                )
            )

    # 2. sudo / wheel group membership snapshot
    group_file = Path("/etc/group")
    if group_file.is_file():
        priv_members: list[str] = []
        for line in group_file.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[0] in {"sudo", "wheel"} and parts[3].strip():
                for member in parts[3].split(","):
                    if member.strip():
                        priv_members.append(f"{parts[0]}:{member.strip()}")
        digest = _short_hash(priv_members)
        meta["sudo_members_count"] = len(priv_members)
        findings.append(
            Finding(
                id=f"persistence:linux:sudo-group:{digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"sudo/wheel members baseline ({len(priv_members)}, hash {digest})",
                detail=", ".join(sorted(priv_members)) or "(none)",
                remediation="Any addition or removal will trigger a diff on the next scan.",
                source="/etc/group",
            )
        )

    # 3. SSH authorized_keys fingerprint snapshot
    key_entries: list[str] = []
    candidate_files = [Path("/root/.ssh/authorized_keys")]
    home_dir = Path("/home")
    if home_dir.is_dir():
        for sub in sorted(home_dir.iterdir()):
            if sub.is_dir():
                candidate_files.append(sub / ".ssh" / "authorized_keys")
    for kf in candidate_files:
        if kf.is_file():
            try:
                for ln in kf.read_text(encoding="utf-8", errors="replace").splitlines():
                    stripped = ln.strip()
                    if stripped and not stripped.startswith("#"):
                        fp = hashlib.sha256(stripped.encode("utf-8")).hexdigest()[:12]
                        key_entries.append(f"{kf.parent.parent.name}:{fp}")
            except OSError:
                pass
    if key_entries:
        k_digest = _short_hash(key_entries)
        meta["ssh_authorized_keys_count"] = len(key_entries)
        findings.append(
            Finding(
                id=f"persistence:linux:ssh-keys:{k_digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"SSH authorized_keys baseline ({len(key_entries)}, hash {k_digest})",
                detail=", ".join(sorted(key_entries)[:8]),
                remediation="Any new SSH key will appear in the diff.",
                source="authorized_keys",
            )
        )

    # 4. /etc/cron.d files
    crond = Path("/etc/cron.d")
    if crond.is_dir():
        cron_files = sorted(p.name for p in crond.iterdir() if p.is_file())
        c_digest = _short_hash(cron_files)
        meta["cron_d_count"] = len(cron_files)
        findings.append(
            Finding(
                id=f"persistence:linux:cron-d:{c_digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"/etc/cron.d baseline ({len(cron_files)} file(s), hash {c_digest})",
                detail=", ".join(cron_files[:10]) or "(empty)",
                remediation="Verify any unknown cron job reported in the diff.",
                source="/etc/cron.d",
            )
        )

    # 5. User crontabs & custom systemd timers
    for spool_str in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        spool = Path(spool_str)
        if spool.is_dir():
            try:
                user_crons = sorted(p.name for p in spool.iterdir() if p.is_file())
                if user_crons:
                    uc_digest = _short_hash(user_crons)
                    meta["user_crons_count"] = len(user_crons)
                    findings.append(
                        Finding(
                            id=f"persistence:linux:user-crons:{uc_digest}",
                            category="persistence",
                            severity=Severity.INFO,
                            title=f"User crontabs baseline ({len(user_crons)} user(s), hash {uc_digest})",
                            detail=", ".join(user_crons[:10]),
                            remediation="Verify any newly added user crontab reported in the diff.",
                            source=spool_str,
                        )
                    )
                break
            except OSError:
                pass

    sysd_dir = Path("/etc/systemd/system")
    if sysd_dir.is_dir():
        try:
            timers = sorted(p.name for p in sysd_dir.glob("*.timer") if p.is_file())
            if timers:
                t_digest = _short_hash(timers)
                meta["systemd_timers_count"] = len(timers)
                findings.append(
                    Finding(
                        id=f"persistence:linux:systemd-timers:{t_digest}",
                        category="persistence",
                        severity=Severity.INFO,
                        title=f"Custom systemd timers baseline ({len(timers)}, hash {t_digest})",
                        detail=", ".join(timers[:10]),
                        remediation="Verify any newly added .timer unit reported in the diff.",
                        source="/etc/systemd/system",
                    )
                )
        except OSError:
            pass

    # 6. Enabled systemd startup services
    if which("systemctl"):
        s_res = run_cmd(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain"],
            timeout=10,
        )
        if s_res.returncode == 0 and s_res.stdout.strip():
            enabled_svcs = sorted({line.split()[0] for line in s_res.stdout.splitlines() if line.strip()})
            if enabled_svcs:
                svc_digest = _short_hash(enabled_svcs)
                meta["startup_services"] = [
                    {"name": s, "detail": "systemd enabled", "third_party": False} for s in enabled_svcs
                ]
                meta["startup_services_count"] = len(enabled_svcs)
                findings.append(
                    Finding(
                        id=f"persistence:linux:startup-services:{svc_digest}",
                        category="persistence",
                        severity=Severity.INFO,
                        title=f"Startup systemd services baseline ({len(enabled_svcs)}, hash {svc_digest})",
                        detail=", ".join(enabled_svcs[:10]),
                        remediation="Any newly enabled startup service will appear in the diff.",
                        source="systemctl list-unit-files",
                    )
                )

    return findings, "linux-files + systemctl", meta


def _check_windows_persistence() -> tuple[list[Finding], str, dict]:
    import winreg  # type: ignore[import-not-found]

    findings: list[Finding] = []
    meta: dict = {}

    # 1. Startup Run keys (HKLM + HKCU)
    run_entries: list[str] = []
    locations = [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, prefix, subkey in locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        run_entries.append(f"{prefix}:{name}={val}")
                        idx += 1
                    except OSError:
                        break
        except OSError:
            pass

    r_digest = _short_hash(run_entries)
    meta["run_keys_count"] = len(run_entries)
    findings.append(
        Finding(
            id=f"persistence:windows:run-keys:{r_digest}",
            category="persistence",
            severity=Severity.INFO,
            title=f"Windows Run keys baseline ({len(run_entries)} entry(s), hash {r_digest})",
            detail="\n".join(sorted(run_entries)[:8]) or "(none)",
            remediation="Any autorun addition or removal will appear in the diff.",
            source="winreg Run",
        )
    )

    # 2. Local Administrators group (EN + FR names)
    admins: list[str] = []
    for grp in ("Administrators", "Administrateurs"):
        res = run_cmd(["net", "localgroup", grp], timeout=10)
        if res.returncode == 0:
            in_members = False
            for line in res.stdout.splitlines():
                s = line.strip()
                if s.startswith("---"):
                    in_members = True
                    continue
                if in_members:
                    if not s or "command completed" in s.lower() or "commande s" in s.lower():
                        break
                    admins.append(s)
            break

    if admins:
        a_digest = _short_hash(admins)
        meta["local_admins_count"] = len(admins)
        findings.append(
            Finding(
                id=f"persistence:windows:admins:{a_digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"Local Administrators baseline ({len(admins)}, hash {a_digest})",
                detail=", ".join(sorted(admins)),
                remediation="Any change in the local Administrators group will be flagged in the diff.",
                source="net localgroup",
            )
        )

    # 3. Non-Microsoft Scheduled Tasks (schtasks)
    sch_res = run_cmd(["schtasks", "/Query", "/FO", "CSV", "/NH"], timeout=15)
    if sch_res.returncode == 0 and sch_res.stdout.strip():
        custom_tasks: set[str] = set()
        for row in csv.reader(io.StringIO(sch_res.stdout)):
            if not row:
                continue
            tname = row[0].strip()
            if tname.startswith("\\") and not tname.startswith("\\Microsoft\\"):
                custom_tasks.add(tname)
        sorted_tasks = sorted(custom_tasks)
        meta["custom_schtasks_count"] = len(sorted_tasks)
        if sorted_tasks:
            s_digest = _short_hash(sorted_tasks)
            findings.append(
                Finding(
                    id=f"persistence:windows:schtasks:{s_digest}",
                    category="persistence",
                    severity=Severity.INFO,
                    title=f"Custom scheduled tasks baseline ({len(sorted_tasks)}, hash {s_digest})",
                    detail=", ".join(sorted_tasks[:10]),
                    remediation="Any new non-Microsoft scheduled task will appear in the diff.",
                    source="schtasks",
                )
            )

    # 4. Windows auto-start Win32 services (HKLM\SYSTEM\CurrentControlSet\Services, Start=2)
    auto_services: list[dict] = []
    services_root = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, services_root) as svcs_key:
            idx = 0
            while True:
                try:
                    svc_name = winreg.EnumKey(svcs_key, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(svcs_key, svc_name) as sk:
                        start_val, _ = winreg.QueryValueEx(sk, "Start")
                        type_val, _ = winreg.QueryValueEx(sk, "Type")
                        if int(start_val) != 2 or int(type_val) not in {16, 32, 272, 288}:
                            continue
                        try:
                            img_raw, _ = winreg.QueryValueEx(sk, "ImagePath")
                            img_path = str(img_raw).strip()
                        except OSError:
                            img_path = ""
                        img_low = img_path.lower()
                        is_system = (
                            "\\windows\\system32\\" in img_low
                            or "%systemroot%\\system32\\" in img_low
                            or img_low.startswith("system32\\")
                        )
                        auto_services.append(
                            {"name": svc_name, "detail": img_path or "(no ImagePath)", "third_party": bool(img_path) and not is_system}
                        )
                except (OSError, ValueError, TypeError):
                    continue
    except OSError:
        pass

    if auto_services:
        auto_services.sort(key=lambda s: (not s["third_party"], s["name"].lower()))
        third_party_list = [s for s in auto_services if s["third_party"]]
        svc_digest = _short_hash([s["name"] for s in auto_services])
        meta["startup_services"] = auto_services
        meta["startup_services_count"] = len(auto_services)
        meta["third_party_startup_services_count"] = len(third_party_list)
        preview = [s["name"] for s in (third_party_list or auto_services)[:10]]
        findings.append(
            Finding(
                id=f"persistence:windows:startup-services:{svc_digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"Windows auto-start services baseline ({len(auto_services)} total, {len(third_party_list)} third-party, hash {svc_digest})",
                detail=", ".join(preview),
                remediation="Any newly added auto-start service will appear in the diff.",
                source="winreg Services",
            )
        )

    return findings, "winreg + net localgroup + schtasks", meta


def _check_macos_persistence() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}
    tools: list[str] = ["launchd-plists"]

    # 1. LaunchDaemons & LaunchAgents (.plist)
    plist_dirs = [Path("/Library/LaunchDaemons"), Path("/Library/LaunchAgents")]
    try:
        plist_dirs.append(Path.home() / "Library" / "LaunchAgents")
    except RuntimeError:
        pass

    launch_items: list[dict] = []
    launch_hash_inputs: list[str] = []
    for d in plist_dirs:
        if not d.is_dir():
            continue
        try:
            for p in sorted(d.glob("*.plist")):
                is_third_party = not p.name.startswith("com.apple.")
                launch_items.append({
                    "name": p.name,
                    "detail": str(d),
                    "third_party": is_third_party,
                })
                launch_hash_inputs.append(f"{d}:{p.name}")
        except OSError:
            pass

    if launch_items:
        launch_items.sort(key=lambda item: item["name"].lower())
        svc_digest = _short_hash(launch_hash_inputs)
        tp_count = sum(1 for item in launch_items if item["third_party"])
        meta["startup_services"] = launch_items
        meta["startup_services_count"] = len(launch_items)
        meta["third_party_startup_services_count"] = tp_count
        findings.append(
            Finding(
                id=f"persistence:macos:launch-items:{svc_digest}",
                category="persistence",
                severity=Severity.INFO,
                title=f"macOS LaunchDaemons/Agents baseline ({len(launch_items)} total, {tp_count} third-party, hash {svc_digest})",
                detail=", ".join(item["name"] for item in launch_items if item["third_party"])[:200] or "No third-party items",
                remediation="Any newly added LaunchDaemon or LaunchAgent will appear in the diff.",
                source="launchd-plists",
            )
        )

    # 2. Local admin group membership
    if which("dscl"):
        tools.append("dscl")
        res = run_cmd(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"], timeout=8)
        if res.returncode == 0 and "GroupMembership:" in res.stdout:
            members = sorted(res.stdout.split("GroupMembership:", 1)[1].split())
            if members:
                a_digest = _short_hash(members)
                findings.append(
                    Finding(
                        id=f"persistence:macos:admins:{a_digest}",
                        category="persistence",
                        severity=Severity.INFO,
                        title=f"macOS admin group baseline ({len(members)}, hash {a_digest})",
                        detail=", ".join(members),
                        remediation="Verify any unexpected admin account reported in the diff.",
                        source="dscl",
                    )
                )

    # 3. Current user's SSH authorized_keys
    try:
        ak = Path.home() / ".ssh" / "authorized_keys"
        if ak.is_file():
            keys = [ln.strip() for ln in ak.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")]
            if keys:
                k_digest = _short_hash(keys)
                findings.append(
                    Finding(
                        id=f"persistence:macos:ssh-keys:{k_digest}",
                        category="persistence",
                        severity=Severity.INFO,
                        title=f"SSH authorized_keys baseline ({len(keys)} key(s), hash {k_digest})",
                        detail=str(ak),
                        remediation="Check diff alerts if an unexpected SSH key appears.",
                        source="authorized_keys",
                    )
                )
    except (RuntimeError, OSError):
        pass

    # 4. User crontab entries
    if which("crontab"):
        cres = run_cmd(["crontab", "-l"], timeout=5)
        if cres.returncode == 0:
            lines = [ln.strip() for ln in cres.stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if lines:
                c_digest = _short_hash(lines)
                findings.append(
                    Finding(
                        id=f"persistence:macos:user-crons:{c_digest}",
                        category="persistence",
                        severity=Severity.INFO,
                        title=f"User crontab baseline ({len(lines)} entry(s), hash {c_digest})",
                        detail="; ".join(lines[:5]),
                        remediation="Inspect newly added user cron jobs reported in the diff.",
                        source="crontab",
                    )
                )

    return findings, " + ".join(tools), meta


def run_check(config: dict) -> CheckResult:
    """Track local persistence and privilege baselines for diff detection."""
    if not config.get("persistence", {}).get("enabled", True):
        return CheckResult(
            name="persistence",
            category="persistence",
            status=Severity.OK,
            summary="Persistence audit disabled in config.json",
            tool_used="disabled",
            available=False,
            findings=[],
            metadata={},
        )

    if os.name == "nt":
        findings, tool_used, meta = _check_windows_persistence()
    elif sys.platform == "darwin":
        findings, tool_used, meta = _check_macos_persistence()
    else:
        findings, tool_used, meta = _check_linux_persistence()

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = "; ".join(f.title for f in findings[:2]) if findings else "No persistence baseline collected"

    return CheckResult(
        name="persistence",
        category="persistence",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata=meta,
    )
