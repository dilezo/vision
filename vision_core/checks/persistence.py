"""Local persistence & privilege drift audit (deterministic hashes for --diff tracking)."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import stat
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which
from vision_core.win_trust import (
    extract_executable_path,
    extract_plist_program,
    has_unquoted_service_spaces,
    is_suspicious_exec_path,
    is_windows_system_path,
    parse_systemd_exec_start,
    verify_file_signature,
    verify_linux_binary_origin,
)


def _safe_id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_")[:48] or "item"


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

    # 4. /etc/cron.d & /etc/crontab (baseline + permissions + suspicious paths)
    crond = Path("/etc/cron.d")
    cron_check_files: list[Path] = []
    if Path("/etc/crontab").is_file():
        cron_check_files.append(Path("/etc/crontab"))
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
        cron_check_files.extend(sorted(p for p in crond.iterdir() if p.is_file()))

    for cf in cron_check_files:
        try:
            mode = stat.S_IMODE(cf.stat().st_mode)
            if mode & 0o002:
                findings.append(
                    Finding(
                        id=f"persistence:linux:cron-world-writable:{_safe_id(cf.name)}",
                        category="persistence",
                        severity=Severity.CRITICAL,
                        title=f"Cron file {cf} is world-writable ({oct(mode)})",
                        detail="Any local user can inject commands executed by cron (root privilege escalation).",
                        remediation=f"Restrict permissions immediately: sudo chmod 644 {cf} && sudo chown root:root {cf}",
                        source=str(cf),
                    )
                )
            for ln in cf.read_text(encoding="utf-8", errors="replace").splitlines():
                st_ln = ln.strip()
                if not st_ln or st_ln.startswith("#"):
                    continue
                if any(marker in st_ln for marker in ("/tmp/", "/var/tmp/", "/dev/shm/")):
                    findings.append(
                        Finding(
                            id=f"persistence:linux:cron-suspicious:{_safe_id(cf.name)}",
                            category="persistence",
                            severity=Severity.HIGH,
                            title=f"Cron job in {cf.name} references transient temp/shm path",
                            detail=st_ln[:180],
                            remediation=f"Inspect {cf} and move legitimate scripts out of /tmp or /dev/shm.",
                            source=str(cf),
                        )
                    )
                    break
        except OSError:
            pass

    # 4b. /etc/ld.so.preload & global LD_PRELOAD (Linux equivalent of AppInit_DLLs)
    ld_preload = Path("/etc/ld.so.preload")
    if ld_preload.is_file():
        try:
            ld_entries = [
                ln.strip()
                for ln in ld_preload.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if ld_entries:
                findings.append(
                    Finding(
                        id="persistence:linux:ld-so-preload",
                        category="persistence",
                        severity=Severity.CRITICAL,
                        title=f"/etc/ld.so.preload injects shared library ({len(ld_entries)} entry)",
                        detail=", ".join(ld_entries[:5]),
                        remediation="Inspect and clear /etc/ld.so.preload immediately unless deployed by verified security tooling.",
                        source="/etc/ld.so.preload",
                    )
                )
        except OSError:
            pass

    global_env_files = [Path("/etc/environment"), Path("/etc/profile")]
    prof_d = Path("/etc/profile.d")
    if prof_d.is_dir():
        try:
            global_env_files.extend(sorted(prof_d.glob("*.sh")))
        except OSError:
            pass
    for gf in global_env_files:
        if not gf.is_file():
            continue
        try:
            for ln in gf.read_text(encoding="utf-8", errors="replace").splitlines():
                st_ln = ln.strip()
                if not st_ln or st_ln.startswith("#"):
                    continue
                if re.search(r"(?:^|\s|export\s+)LD_PRELOAD\s*=", st_ln):
                    findings.append(
                        Finding(
                            id=f"persistence:linux:global-ld-preload:{_safe_id(gf.name)}",
                            category="persistence",
                            severity=Severity.CRITICAL,
                            title=f"Global LD_PRELOAD hijacking configured in {gf}",
                            detail=st_ln[:180],
                            remediation=f"Remove unauthorized LD_PRELOAD entries from {gf}.",
                            source=str(gf),
                        )
                    )
                    break
        except OSError:
            pass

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

    # 6. Enabled systemd startup services + custom unit ExecStart/origin audit
    if which("systemctl"):
        s_res = run_cmd(
            ["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain"],
            timeout=10,
        )
        if s_res.returncode == 0 and s_res.stdout.strip():
            enabled_svcs = sorted({line.split()[0] for line in s_res.stdout.splitlines() if line.strip()})
            if enabled_svcs:
                svc_digest = _short_hash(enabled_svcs)
                origin_cache: dict[str, str] = {}
                svcs_meta: list[dict] = []
                unmanaged_count = 0
                tp_count = 0

                for svc in enabled_svcs:
                    unit_file = Path("/etc/systemd/system") / svc
                    is_custom = False
                    if unit_file.exists():
                        try:
                            resolved_u = str(unit_file.resolve())
                            is_custom = not (
                                resolved_u == "/dev/null"
                                or resolved_u.startswith("/lib/systemd/")
                                or resolved_u.startswith("/usr/lib/systemd/")
                            )
                        except OSError:
                            is_custom = not unit_file.is_symlink()

                    if is_custom:
                        tp_count += 1
                        exe_path: str | None = None
                        try:
                            exe_path = parse_systemd_exec_start(unit_file.read_text(encoding="utf-8", errors="replace"))
                        except OSError:
                            pass
                        origin = verify_linux_binary_origin(exe_path, origin_cache)
                        susp, susp_reason = is_suspicious_exec_path(exe_path or "")
                        svcs_meta.append({
                            "name": svc,
                            "detail": exe_path or str(unit_file),
                            "third_party": True,
                            "signature": origin,
                        })
                        ssvc = _safe_id(svc)
                        if origin == "World-Writable":
                            unmanaged_count += 1
                            findings.append(
                                Finding(
                                    id=f"persistence:linux:service-world-writable:{ssvc}",
                                    category="persistence",
                                    severity=Severity.CRITICAL,
                                    title=f"Custom systemd service '{svc}' binary is world-writable",
                                    detail=f"ExecStart: {exe_path}",
                                    remediation=f"Remove world-writable permission (sudo chmod o-w {exe_path}) immediately.",
                                    source=str(unit_file),
                                )
                            )
                        elif susp:
                            findings.append(
                                Finding(
                                    id=f"persistence:linux:service-suspicious-path:{ssvc}",
                                    category="persistence",
                                    severity=Severity.HIGH,
                                    title=f"Custom systemd service '{svc}' runs from {susp_reason}",
                                    detail=f"ExecStart: {exe_path}",
                                    remediation=f"Investigate custom unit {unit_file} and move legitimate binaries out of temp/shm folders.",
                                    source=str(unit_file),
                                )
                            )
                        elif origin == "Unmanaged":
                            unmanaged_count += 1
                            findings.append(
                                Finding(
                                    id=f"persistence:linux:service-unmanaged:{ssvc}",
                                    category="persistence",
                                    severity=Severity.LOW,
                                    title=f"Custom systemd service '{svc}' runs an unmanaged binary",
                                    detail=f"ExecStart: {exe_path} (not owned by any distro package)",
                                    remediation=f"Confirm '{svc}' ({exe_path}) is an intentional local binary owned by root:root (chmod 755).",
                                    source=str(unit_file),
                                )
                            )
                    else:
                        svcs_meta.append({"name": svc, "detail": "systemd enabled", "third_party": False, "signature": "OS / Std"})

                svcs_meta.sort(key=lambda s: (not s["third_party"], s["name"].lower()))
                meta["startup_services"] = svcs_meta
                meta["startup_services_count"] = len(enabled_svcs)
                meta["third_party_startup_services_count"] = tp_count
                meta["unsigned_services_count"] = unmanaged_count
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
    sig_cache: dict[str, str] = {}

    # 1. Startup Run & RunOnce keys (HKLM + HKCU) with binary signature checks
    run_entries: list[str] = []
    autorun_entries: list[dict] = []
    locations = [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM\\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU\\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM\\RunOnce", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER, "HKCU\\RunOnce", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive, prefix, subkey in locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        val_str = str(val)
                        short_pref = prefix.split("\\", 1)[0]
                        run_entries.append(f"{short_pref}:{name}={val_str}")
                        exe_path = extract_executable_path(val_str)
                        sig = "OS / Std" if (exe_path and is_windows_system_path(exe_path)) else verify_file_signature(exe_path, sig_cache)
                        autorun_entries.append({
                            "name": str(name),
                            "location": prefix,
                            "command": val_str,
                            "path": exe_path or "",
                            "signature": sig,
                        })
                        susp, susp_reason = is_suspicious_exec_path(exe_path or val_str)
                        sname = _safe_id(f"{prefix}_{name}")
                        if sig == "Tampered":
                            findings.append(
                                Finding(
                                    id=f"persistence:autorun:tampered:{sname}",
                                    category="persistence",
                                    severity=Severity.CRITICAL,
                                    title=f"Registry autorun '{name}' has an INVALID/TAMPERED signature",
                                    detail=f"{prefix}: {val_str}",
                                    remediation=f"Remove '{name}' from {prefix} immediately and scan '{exe_path or val_str}' for malware.",
                                    source="winreg + WinVerifyTrust",
                                )
                            )
                        elif susp:
                            findings.append(
                                Finding(
                                    id=f"persistence:autorun:suspicious-path:{sname}",
                                    category="persistence",
                                    severity=Severity.HIGH,
                                    title=f"Registry autorun '{name}' executes from suspicious directory ({susp_reason})",
                                    detail=f"{prefix}: {val_str} (Signature: {sig})",
                                    remediation=f"Inspect '{exe_path or val_str}' and remove the autorun entry '{name}' from {prefix} if unrecognized.",
                                    source="winreg Run",
                                )
                            )
                        elif sig in {"Unsigned", "Untrusted"}:
                            findings.append(
                                Finding(
                                    id=f"persistence:autorun:unsigned:{sname}",
                                    category="persistence",
                                    severity=Severity.LOW,
                                    title=f"Registry autorun '{name}' points to an {sig.lower()} binary",
                                    detail=f"{prefix}: {exe_path or val_str}",
                                    remediation=f"Verify that '{name}' ({exe_path or val_str}) is legitimate, or remove it from {prefix}.",
                                    source="winreg + WinVerifyTrust",
                                )
                            )
                        idx += 1
                    except OSError:
                        break
        except OSError:
            pass

    meta["autorun_entries"] = autorun_entries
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

    # 1b. High-risk DLL Injection & Logon Hijack Registry Keys (AppInit_DLLs, Winlogon, IFEO)
    for label, subkey in [
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
        ("WOW6432Node", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"),
    ]:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as wk:
                try:
                    load_appinit, _ = winreg.QueryValueEx(wk, "LoadAppInit_DLLs")
                except OSError:
                    load_appinit = 0
                try:
                    appinit_dlls, _ = winreg.QueryValueEx(wk, "AppInit_DLLs")
                except OSError:
                    appinit_dlls = ""
                if int(load_appinit or 0) == 1 and str(appinit_dlls or "").strip():
                    findings.append(
                        Finding(
                            id=f"persistence:windows:appinit-dlls:{label.lower()}",
                            category="persistence",
                            severity=Severity.CRITICAL,
                            title=f"AppInit_DLLs injection is enabled ({label})",
                            detail=f"LoadAppInit_DLLs=1, AppInit_DLLs={appinit_dlls}",
                            remediation="Set LoadAppInit_DLLs=0 and clear AppInit_DLLs unless explicitly required by verified security software.",
                            source="winreg AppInit_DLLs",
                        )
                    )
        except OSError:
            pass

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon") as wl:
            try:
                shell_val, _ = winreg.QueryValueEx(wl, "Shell")
                shell_low = str(shell_val).strip().lower()
                if shell_low and shell_low not in {"explorer.exe", "c:\\windows\\explorer.exe"}:
                    findings.append(
                        Finding(
                            id="persistence:windows:winlogon-shell",
                            category="persistence",
                            severity=Severity.HIGH,
                            title="Non-standard Winlogon Shell registry value",
                            detail=f"Winlogon\\Shell = {shell_val}",
                            remediation="Restore Winlogon\\Shell to 'explorer.exe' unless a custom shell is intentionally deployed.",
                            source="winreg Winlogon",
                        )
                    )
            except OSError:
                pass
            try:
                ui_val, _ = winreg.QueryValueEx(wl, "Userinit")
                ui_parts = [p.strip() for p in str(ui_val).split(",") if p.strip()]
                unexpected_ui = [p for p in ui_parts if not (p.lower() == "userinit.exe" or p.lower().endswith("\\system32\\userinit.exe"))]
                if unexpected_ui:
                    findings.append(
                        Finding(
                            id="persistence:windows:winlogon-userinit",
                            category="persistence",
                            severity=Severity.HIGH,
                            title="Additional binary registered in Winlogon Userinit",
                            detail=f"Unexpected Userinit entry: {', '.join(unexpected_ui)}",
                            remediation="Restore Winlogon\\Userinit to 'C:\\Windows\\system32\\userinit.exe,' after investigating extra entries.",
                            source="winreg Winlogon",
                        )
                    )
            except OSError:
                pass
    except OSError:
        pass

    ifeo_hits: list[str] = []
    ifeo_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_root) as ik:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(ik, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(ik, sub) as sk:
                        dbg, _ = winreg.QueryValueEx(sk, "Debugger")
                        dbg_str = str(dbg).strip()
                        if dbg_str:
                            ifeo_hits.append(f"{sub} -> {dbg_str}")
                            findings.append(
                                Finding(
                                    id=f"persistence:windows:ifeo-debugger:{_safe_id(sub)}",
                                    category="persistence",
                                    severity=Severity.HIGH,
                                    title=f"IFEO Debugger hijack registered for '{sub}'",
                                    detail=f"Image File Execution Options\\{sub}\\Debugger = {dbg_str}",
                                    remediation=f"Remove the IFEO Debugger value under '{sub}' unless intentionally configured for software debugging.",
                                    source="winreg IFEO",
                                )
                            )
                except OSError:
                    continue
    except OSError:
        pass
    if ifeo_hits:
        meta["ifeo_debuggers"] = ifeo_hits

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

    # 3. Non-Microsoft Scheduled Tasks (schtasks /V with /NH fallback)
    sch_res = run_cmd(["schtasks", "/Query", "/FO", "CSV", "/V", "/NH"], timeout=15)
    verbose_tasks = sch_res.returncode == 0 and bool(sch_res.stdout.strip())
    if not verbose_tasks:
        sch_res = run_cmd(["schtasks", "/Query", "/FO", "CSV", "/NH"], timeout=15)
    if sch_res.returncode == 0 and sch_res.stdout.strip():
        custom_tasks: dict[str, str] = {}
        for row in csv.reader(io.StringIO(sch_res.stdout)):
            if not row:
                continue
            if verbose_tasks and len(row) >= 2 and row[1].strip().startswith("\\"):
                tname = row[1].strip()
                tcmd = row[8].strip() if len(row) > 8 else ""
            else:
                tname = row[0].strip()
                tcmd = ""
            if tname.startswith("\\") and not tname.startswith("\\Microsoft\\"):
                if tname not in custom_tasks:
                    custom_tasks[tname] = tcmd
        sorted_tasks = sorted(custom_tasks.keys())
        meta["custom_schtasks_count"] = len(sorted_tasks)
        for tname in sorted_tasks:
            tcmd = custom_tasks[tname]
            if tcmd:
                susp, susp_reason = is_suspicious_exec_path(tcmd)
                if susp:
                    findings.append(
                        Finding(
                            id=f"persistence:schtask:suspicious-path:{_safe_id(tname)}",
                            category="persistence",
                            severity=Severity.HIGH,
                            title=f"Scheduled task '{tname}' runs from suspicious path ({susp_reason})",
                            detail=f"Command: {tcmd[:200]}",
                            remediation=f"Inspect and delete unrecognized scheduled task '{tname}' via Task Scheduler or schtasks.",
                            source="schtasks",
                        )
                    )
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

    # 4. Windows auto-start Win32 services (Start=2) + signatures & unquoted path audit
    auto_services: list[dict] = []
    unsigned_svcs = 0
    unquoted_svcs = 0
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

                        is_tp = bool(img_path) and not is_windows_system_path(img_path)
                        exe_path = extract_executable_path(img_path) if img_path else None
                        sig = "OS / Std" if not is_tp else verify_file_signature(exe_path, sig_cache)

                        if img_path and has_unquoted_service_spaces(img_path):
                            unquoted_svcs += 1
                            findings.append(
                                Finding(
                                    id=f"persistence:windows:unquoted-service:{_safe_id(svc_name)}",
                                    category="persistence",
                                    severity=Severity.MEDIUM,
                                    title=f"Unquoted Windows service path on '{svc_name}'",
                                    detail=f"ImagePath: {img_path}",
                                    remediation=f"Enclose the executable path in double quotes under HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc_name}\\ImagePath.",
                                    source="winreg Services",
                                )
                            )

                        if is_tp:
                            susp, susp_reason = is_suspicious_exec_path(exe_path or img_path)
                            if sig == "Tampered":
                                unsigned_svcs += 1
                                findings.append(
                                    Finding(
                                        id=f"persistence:service:tampered:{_safe_id(svc_name)}",
                                        category="persistence",
                                        severity=Severity.CRITICAL,
                                        title=f"Auto-start service '{svc_name}' has an INVALID/TAMPERED signature",
                                        detail=f"Binary: {exe_path or img_path}",
                                        remediation=f"Stop and disable service '{svc_name}' immediately and scan '{exe_path or img_path}'.",
                                        source="WinVerifyTrust",
                                    )
                                )
                            elif susp:
                                findings.append(
                                    Finding(
                                        id=f"persistence:service:suspicious-path:{_safe_id(svc_name)}",
                                        category="persistence",
                                        severity=Severity.HIGH,
                                        title=f"Auto-start service '{svc_name}' runs from suspicious directory ({susp_reason})",
                                        detail=f"ImagePath: {img_path} (Signature: {sig})",
                                        remediation=f"Investigate service '{svc_name}' and remove it if unauthorized.",
                                        source="winreg Services",
                                    )
                                )
                            elif sig in {"Unsigned", "Untrusted"}:
                                unsigned_svcs += 1
                                findings.append(
                                    Finding(
                                        id=f"persistence:service:unsigned:{_safe_id(svc_name)}",
                                        category="persistence",
                                        severity=Severity.MEDIUM,
                                        title=f"Auto-start service '{svc_name}' uses an {sig.lower()} binary",
                                        detail=f"Binary: {exe_path or img_path}",
                                        remediation=f"Verify unsigned service '{svc_name}' ({exe_path or img_path}); disable or remove it if unrecognized.",
                                        source="WinVerifyTrust",
                                    )
                                )

                        auto_services.append(
                            {
                                "name": svc_name,
                                "detail": img_path or "(no ImagePath)",
                                "third_party": is_tp,
                                "signature": sig,
                            }
                        )
                except (OSError, ValueError, TypeError):
                    continue
    except OSError:
        pass

    meta["unsigned_services_count"] = unsigned_svcs
    meta["unquoted_services_count"] = unquoted_svcs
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

    return findings, "winreg + WinVerifyTrust + net localgroup + schtasks", meta


def _check_macos_persistence() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}
    tools: list[str] = ["launchd-plists"]

    # 1. LaunchDaemons & LaunchAgents (.plist) + DYLD_INSERT_LIBRARIES + codesign
    plist_dirs = [Path("/Library/LaunchDaemons"), Path("/Library/LaunchAgents")]
    try:
        plist_dirs.append(Path.home() / "Library" / "LaunchAgents")
    except RuntimeError:
        pass

    launch_items: list[dict] = []
    launch_hash_inputs: list[str] = []
    sig_cache: dict[str, str] = {}
    unsigned_mac = 0
    for d in plist_dirs:
        if not d.is_dir():
            continue
        try:
            for p in sorted(d.glob("*.plist")):
                is_third_party = not p.name.startswith("com.apple.")
                prog: str | None = None
                dyld_ins: str | None = None
                sig = "OS / Std"
                if is_third_party:
                    try:
                        prog, dyld_ins = extract_plist_program(p.read_bytes())
                    except OSError:
                        pass
                    if dyld_ins:
                        findings.append(
                            Finding(
                                id=f"persistence:macos:dyld-insert:{_safe_id(p.name)}",
                                category="persistence",
                                severity=Severity.CRITICAL,
                                title=f"LaunchItem '{p.name}' injects DYLD_INSERT_LIBRARIES",
                                detail=f"DYLD_INSERT_LIBRARIES={dyld_ins} ({p})",
                                remediation=f"Inspect and remove unauthorized DYLD_INSERT_LIBRARIES injection from {p}.",
                                source="launchd-plists",
                            )
                        )
                    sig = verify_file_signature(prog, sig_cache)
                    susp, susp_reason = is_suspicious_exec_path(prog or "")
                    sp = _safe_id(p.name)
                    if sig == "Tampered":
                        unsigned_mac += 1
                        findings.append(
                            Finding(
                                id=f"persistence:macos:tampered:{sp}",
                                category="persistence",
                                severity=Severity.CRITICAL,
                                title=f"LaunchItem '{p.name}' binary has an INVALID/TAMPERED code signature",
                                detail=f"Program: {prog} ({p})",
                                remediation=f"Unload '{p.name}' via launchctl and verify/reinstall '{prog}'.",
                                source="codesign",
                            )
                        )
                    elif susp:
                        findings.append(
                            Finding(
                                id=f"persistence:macos:suspicious-path:{sp}",
                                category="persistence",
                                severity=Severity.HIGH,
                                title=f"LaunchItem '{p.name}' runs from {susp_reason}",
                                detail=f"Program: {prog} ({p})",
                                remediation=f"Inspect '{prog}' and remove {p} if unrecognized.",
                                source="launchd-plists",
                            )
                        )
                    elif sig in {"Unsigned", "Untrusted"}:
                        unsigned_mac += 1
                        is_daemon = str(d) == "/Library/LaunchDaemons"
                        findings.append(
                            Finding(
                                id=f"persistence:macos:unsigned:{sp}",
                                category="persistence",
                                severity=Severity.MEDIUM if is_daemon else Severity.LOW,
                                title=f"LaunchItem '{p.name}' uses an {sig.lower()} binary",
                                detail=f"Program: {prog} ({p})",
                                remediation=f"Confirm '{prog}' is legitimate or unload {p}.",
                                source="codesign",
                            )
                        )

                launch_items.append({
                    "name": p.name,
                    "detail": f"{d} -> {prog}" if prog else str(d),
                    "third_party": is_third_party,
                    "signature": sig,
                })
                launch_hash_inputs.append(f"{d}:{p.name}")
        except OSError:
            pass

    meta["unsigned_services_count"] = unsigned_mac
    if launch_items:
        launch_items.sort(key=lambda item: (not item["third_party"], item["name"].lower()))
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
