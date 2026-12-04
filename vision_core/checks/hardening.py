"""Local OS hardening check (zero network): permissions/sysctl/Lynis on Linux, UAC/RDP/SMBv1/LSA on Windows."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


def _check_linux_hardening(cfg: dict) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = ["stat/proc-sys"]
    meta: dict = {}

    # 1. Sensitive file permissions
    shadow = Path("/etc/shadow")
    if shadow.exists():
        try:
            mode = stat.S_IMODE(shadow.stat().st_mode)
            if mode & 0o004:
                findings.append(
                    Finding(
                        id="hardening:linux:shadow-world-readable",
                        category="hardening",
                        severity=Severity.CRITICAL,
                        title="/etc/shadow is world-readable",
                        detail=f"Current permissions: {oct(mode)}",
                        remediation="Run: sudo chmod 640 /etc/shadow",
                        source="os.stat",
                    )
                )
        except OSError:
            pass

    for path_str, max_other in [("/etc/ssh/sshd_config", 0o002), ("/etc/sudoers", 0o007)]:
        p = Path(path_str)
        if p.exists():
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & max_other:
                    findings.append(
                        Finding(
                            id=f"hardening:linux:perm:{p.name}",
                            category="hardening",
                            severity=Severity.HIGH,
                            title=f"Overly permissive permissions on {path_str}",
                            detail=f"Current permissions: {oct(mode)}",
                            remediation=f"Restrict permissions on {path_str}.",
                            source="os.stat",
                        )
                    )
            except OSError:
                pass

    # 2. Kernel sysctl settings via /proc/sys
    sysctls = [
        ("/proc/sys/kernel/randomize_va_space", "2", Severity.HIGH, "ASLR disabled or partial"),
        ("/proc/sys/fs/protected_symlinks", "1", Severity.MEDIUM, "fs.protected_symlinks disabled"),
        ("/proc/sys/net/ipv4/conf/all/accept_redirects", "0", Severity.MEDIUM, "ICMP redirects accepted"),
    ]
    sysctl_meta: dict[str, str] = {}
    for proc_path, expected, sev, label in sysctls:
        p = Path(proc_path)
        if p.is_file():
            try:
                val = p.read_text(encoding="utf-8", errors="replace").strip()
                key = proc_path.replace("/proc/sys/", "").replace("/", ".")
                sysctl_meta[key] = val
                if val != expected:
                    findings.append(
                        Finding(
                            id=f"hardening:sysctl:{key}",
                            category="hardening",
                            severity=sev,
                            title=f"{label} ({key}={val})",
                            detail=f"Expected value: {expected}",
                            remediation=f"Set {key} = {expected} in /etc/sysctl.d/99-hardening.conf",
                            source="/proc/sys",
                        )
                    )
            except OSError:
                pass
    meta["sysctls"] = sysctl_meta

    # Optional Lynis quick audit
    if cfg.get("run_lynis", False) and which("lynis"):
        tools.append("lynis")
        res = run_cmd(["lynis", "audit", "system", "--quick", "--no-colors"], timeout=90)
        for line in res.stdout.splitlines():
            if "Hardening index" in line:
                meta["lynis_hardening_index"] = line.strip()
                break

    # LUKS disk encryption & UEFI Secure Boot
    if which("lsblk"):
        lres = run_cmd(["lsblk", "-no", "FSTYPE"], timeout=8)
        if lres.returncode == 0:
            meta["luks_detected"] = "crypto_luks" in lres.stdout.lower()
    if which("mokutil"):
        mres = run_cmd(["mokutil", "--sb-state"], timeout=8)
        if mres.returncode == 0:
            meta["secure_boot_enabled"] = "secureboot enabled" in mres.stdout.lower()

    return findings, " + ".join(tools), meta


def _read_reg_dword(hive, subkey: str, value_name: str) -> int | None:
    import winreg  # type: ignore[import-not-found]

    try:
        with winreg.OpenKey(hive, subkey) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
    except (FileNotFoundError, PermissionError, ValueError, TypeError):
        return None


def _check_windows_hardening() -> tuple[list[Finding], str, dict]:
    import winreg  # type: ignore[import-not-found]

    findings: list[Finding] = []
    meta: dict = {}

    # 1. UAC
    uac = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    meta["uac_enable_lua"] = uac
    if uac == 0:
        findings.append(
            Finding(
                id="hardening:windows:uac-disabled",
                category="hardening",
                severity=Severity.HIGH,
                title="UAC (User Account Control) is disabled",
                detail="EnableLUA = 0 in registry.",
                remediation="Re-enable UAC (EnableLUA = 1).",
                source="winreg",
            )
        )

    # 2. RDP & NLA
    rdp_deny = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    meta["rdp_disabled"] = (rdp_deny == 1)
    if rdp_deny == 0:
        nla = _read_reg_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        )
        if nla != 1:
            findings.append(
                Finding(
                    id="hardening:windows:rdp-no-nla",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="RDP enabled without NLA (Network Level Authentication)",
                    detail=f"fDenyTSConnections=0 and UserAuthentication={nla}.",
                    remediation="Enable NLA for RDP (UserAuthentication = 1) or restrict access via VPN.",
                    source="winreg",
                )
            )

    # 3. SMBv1
    smb1 = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    meta["smbv1_enabled"] = (smb1 == 1)
    if smb1 == 1:
        findings.append(
            Finding(
                id="hardening:windows:smbv1-enabled",
                category="hardening",
                severity=Severity.HIGH,
                title="Deprecated SMBv1 protocol is enabled",
                detail="LanmanServer\\Parameters\\SMB1 = 1.",
                remediation="Disable SMBv1 (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).",
                source="winreg",
            )
        )

    # 4. LSA Protection (RunAsPPL)
    lsa_ppl = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
    )
    meta["lsa_run_as_ppl"] = lsa_ppl
    if lsa_ppl not in {1, 2}:
        findings.append(
            Finding(
                id="hardening:windows:lsa-ppl-off",
                category="hardening",
                severity=Severity.INFO,
                title="LSA Protection (RunAsPPL) is not enabled",
                detail="RunAsPPL missing or 0 in Control\\Lsa.",
                remediation="Consider enabling LSA Protection in Windows Security -> Core isolation.",
                source="winreg",
            )
        )

    # 5. UEFI Secure Boot
    sb = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    if sb is not None:
        meta["secure_boot_enabled"] = (sb == 1)
        if sb == 0:
            findings.append(
                Finding(
                    id="hardening:windows:secureboot-off",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title="UEFI Secure Boot is disabled",
                    detail="UEFISecureBootEnabled = 0 in registry.",
                    remediation="Enable UEFI Secure Boot in your BIOS/UEFI firmware settings.",
                    source="winreg",
                )
            )

    # 6. HVCI / Memory Integrity
    hvci = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    meta["hvci_enabled"] = (hvci == 1)
    if hvci != 1:
        findings.append(
            Finding(
                id="hardening:windows:hvci-off",
                category="hardening",
                severity=Severity.LOW,
                title="Memory Integrity (HVCI) is disabled",
                detail=f"HypervisorEnforcedCodeIntegrity\\Enabled = {hvci}.",
                remediation="Enable Memory Integrity (HVCI) in Windows Security -> Device Security -> Core Isolation.",
                source="winreg",
            )
        )

    # 7. BitLocker on C:
    tools_list = ["winreg"]
    if which("manage-bde"):
        tools_list.append("manage-bde")
        bres = run_cmd(["manage-bde", "-status", "C:"], timeout=10)
        bout = (bres.stdout + "\n" + bres.stderr).lower()
        if "protection on" in bout or "protection activ" in bout:
            meta["bitlocker_c"] = "On"
        elif "protection off" in bout or "protection d" in bout:
            meta["bitlocker_c"] = "Off"
            findings.append(
                Finding(
                    id="hardening:windows:bitlocker-off",
                    category="hardening",
                    severity=Severity.MEDIUM,
                    title="BitLocker protection is Off on drive C:",
                    detail="manage-bde -status C: reports Protection Off.",
                    remediation="Enable BitLocker encryption on C: in Windows Settings -> Privacy & security -> Device encryption.",
                    source="manage-bde",
                )
            )
        else:
            meta["bitlocker_c"] = "Unknown (requires Admin)"
    else:
        meta["bitlocker_c"] = "Unavailable"

    return findings, " + ".join(tools_list), meta


def _check_macos_hardening() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = ["stat"]
    meta: dict = {}

    if which("fdesetup"):
        tools.append("fdesetup")
        res = run_cmd(["fdesetup", "status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "filevault is off" in out:
            meta["filevault_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:filevault-off",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="FileVault disk encryption is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Enable FileVault in System Settings -> Privacy & Security -> FileVault.",
                    source="fdesetup",
                )
            )
        elif "filevault is on" in out:
            meta["filevault_enabled"] = True

    if which("csrutil"):
        tools.append("csrutil")
        res = run_cmd(["csrutil", "status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "disabled" in out:
            meta["sip_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:sip-disabled",
                    category="hardening",
                    severity=Severity.CRITICAL,
                    title="System Integrity Protection (SIP) is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Boot into macOS Recovery and run csrutil enable to restore System Integrity Protection.",
                    source="csrutil",
                )
            )
        elif "enabled" in out:
            meta["sip_enabled"] = True

    if which("spctl"):
        tools.append("spctl")
        res = run_cmd(["spctl", "--status"], timeout=10)
        out = (res.stdout + " " + res.stderr).lower()
        if "assessments disabled" in out:
            meta["gatekeeper_enabled"] = False
            findings.append(
                Finding(
                    id="hardening:macos:gatekeeper-disabled",
                    category="hardening",
                    severity=Severity.HIGH,
                    title="macOS Gatekeeper is disabled",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Enable Gatekeeper with sudo spctl --master-enable or in System Settings -> Privacy & Security.",
                    source="spctl",
                )
            )
        elif "assessments enabled" in out:
            meta["gatekeeper_enabled"] = True

    for path_str in ("/etc/ssh/sshd_config", "/etc/sudoers"):
        p = Path(path_str)
        if p.exists():
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & 0o002:
                    findings.append(
                        Finding(
                            id=f"hardening:macos:perm:{p.name}",
                            category="hardening",
                            severity=Severity.HIGH,
                            title=f"{path_str} is world-writable ({oct(mode)})",
                            detail=f"Permissions {oct(mode)} allow unprivileged modifications.",
                            remediation=f"Restrict permissions on {path_str} (chmod 600 or 440).",
                            source=path_str,
                        )
                    )
            except OSError:
                pass

    return findings, " + ".join(tools), meta


def run_check(config: dict) -> CheckResult:
    """Audit baseline local OS hardening settings."""
    h_cfg = config.get("hardening", {})
    if os.name == "nt":
        findings, tool_used, meta = _check_windows_hardening()
    elif sys.platform == "darwin":
        findings, tool_used, meta = _check_macos_hardening()
    else:
        findings, tool_used, meta = _check_linux_hardening(h_cfg)

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    if findings:
        summary = f"{len(findings)} hardening finding(s)"
    else:
        summary = "Local hardening checks passed"

    return CheckResult(
        name="hardening",
        category="hardening",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata=meta,
    )
