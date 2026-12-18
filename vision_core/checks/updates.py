"""Pending OS and package updates check for Linux (apt/dnf/apk), Windows, and macOS."""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import prefetch_cmds, run_cmd, which


def _parse_apt_kept_back(stdout: str) -> list[str]:
    """Extract kept-back package names from `apt-get -s upgrade` output (EN & FR)."""
    kept: list[str] = []
    in_kept = False
    for line in stdout.splitlines():
        low = line.strip().lower()
        if (
            "packages have been kept back" in low
            or "paquets suivants ont été conservés" in low
            or "paquets suivants ont ete conserves" in low
        ):
            in_kept = True
            continue
        if in_kept:
            if line.startswith((" ", "\t")) and line.strip():
                for tok in line.strip().split():
                    if tok and tok not in kept:
                        kept.append(tok)
            else:
                in_kept = False
    return kept


def _parse_fwupdmgr_updates(stdout: str) -> list[dict[str, str]]:
    """Parse pending device firmware updates from `fwupdmgr get-updates` (JSON or text)."""
    raw = (stdout or "").strip()
    if not raw:
        return []

    updates: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
            devices = data.get("Devices") or []
            if isinstance(devices, list):
                for dev in devices:
                    if not isinstance(dev, dict):
                        continue
                    dname = str(dev.get("Name") or dev.get("DeviceId") or "Device").strip()
                    current = str(dev.get("Version") or "").strip()
                    releases = dev.get("Releases") or []
                    if not isinstance(releases, list) or not releases:
                        continue
                    latest_rel = releases[0] if isinstance(releases[0], dict) else {}
                    new_ver = str(latest_rel.get("Version") or "").strip()
                    if not new_ver:
                        continue
                    key = (dname, new_ver)
                    if key not in seen:
                        seen.add(key)
                        updates.append({"device": dname, "current": current or "?", "new_version": new_ver})
            return updates[:15]
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    current_dev = ""
    current_ver = ""
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m_dev = re.match(r"^(?:├─|└─|│\s*)*([A-Za-z0-9][^\n:]{2,60}):\s*$", stripped)
        if m_dev and "version" not in stripped.lower():
            current_dev = m_dev.group(1).strip()
            current_ver = ""
            continue
        if not line[0].isspace() and not stripped.endswith(":") and "has firmware update" not in stripped.lower():
            if len(stripped) < 70 and ":" not in stripped:
                current_dev = stripped
                current_ver = ""
        m_cur = re.search(r"Current version:\s*(\S+)", stripped, re.IGNORECASE)
        if m_cur:
            current_ver = m_cur.group(1).strip()
        m_new = re.search(r"(?:New version|Upgrade version):\s*(\S+)", stripped, re.IGNORECASE)
        if m_new:
            new_ver = m_new.group(1).strip()
            dname = current_dev or "Firmware device"
            key = (dname, new_ver)
            if key not in seen:
                seen.add(key)
                updates.append({"device": dname, "current": current_ver or "?", "new_version": new_ver})
    return updates[:15]


def _check_linux_firmware_updates(findings: list[Finding], meta: dict) -> bool:
    """Query cached LVFS firmware updates via fwupdmgr (zero unsolicited network calls)."""
    if not which("fwupdmgr"):
        return False
    res = run_cmd(["fwupdmgr", "get-updates", "--no-unreported-check", "--json"], timeout=10)
    if res.not_found or res.timed_out:
        return False
    out = res.stdout or ""
    if res.returncode not in {0, 2} or not out.strip().startswith("{"):
        res_txt = run_cmd(["fwupdmgr", "get-updates", "--no-unreported-check"], timeout=10)
        if res_txt.not_found or res_txt.timed_out:
            return False
        out = res_txt.stdout or ""
    fw_ups = _parse_fwupdmgr_updates(out)
    meta["firmware_updates_count"] = len(fw_ups)
    if fw_ups:
        preview = ", ".join(f"{u['device']} ({u['current']} -> {u['new_version']})" for u in fw_ups[:6])
        findings.append(
            Finding(
                id="updates:linux:firmware",
                category="updates",
                severity=Severity.MEDIUM,
                title=f"{len(fw_ups)} device firmware update(s) available (fwupdmgr)",
                detail=preview,
                remediation="Inspect with 'fwupdmgr get-updates' and apply via: sudo fwupdmgr update",
                source="fwupdmgr",
            )
        )
    return True


def _parse_needrestart_batch(stdout: str) -> dict:
    """Parse `needrestart -b` machine-readable batch output."""
    services: list[str] = []
    seen: set[str] = set()
    kernel_status: int | None = None
    microcode_status: int | None = None
    kernel_current = ""
    kernel_expected = ""

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().upper()
        val = val.strip()
        if key == "NEEDRESTART-SVC" and val:
            if val not in seen:
                seen.add(val)
                services.append(val)
        elif key == "NEEDRESTART-KSTA":
            try:
                kernel_status = int(val)
            except ValueError:
                pass
        elif key == "NEEDRESTART-KCUR" and val:
            kernel_current = val
        elif key == "NEEDRESTART-KEXP" and val:
            kernel_expected = val
        elif key == "NEEDRESTART-UCSTA":
            try:
                microcode_status = int(val)
            except ValueError:
                pass

    return {
        "services": services,
        "kernel_status": kernel_status,
        "kernel_current": kernel_current,
        "kernel_expected": kernel_expected,
        "microcode_status": microcode_status,
    }


def _parse_needs_restarting_services(stdout: str) -> list[str]:
    """Parse `needs-restarting -s` output into deduplicated systemd service unit names."""
    services: list[str] = []
    seen: set[str] = set()
    for raw_line in (stdout or "").splitlines():
        tok = raw_line.strip()
        if not tok:
            continue
        if tok.lower().startswith("last metadata"):
            continue
        unit = tok.split()[0].strip()
        if unit and unit not in seen:
            seen.add(unit)
            services.append(unit)
    return services


def _check_linux_needrestart(findings: list[Finding], meta: dict) -> str | None:
    """Detect Linux services still referencing outdated libraries after patching."""
    if which("needrestart"):
        res = run_cmd(["needrestart", "-b"], timeout=15)
        if not res.not_found and not res.timed_out:
            parsed = _parse_needrestart_batch(res.stdout or "")
            meta["needrestart"] = parsed
            services = parsed["services"]
            if services:
                preview = ", ".join(services[:10])
                suffix = f" (+{len(services) - 10})" if len(services) > 10 else ""
                remed = f"Restart affected services: sudo systemctl restart {' '.join(services[:6])}"
                if len(services) > 6:
                    remed += " (or run: sudo needrestart)"
                findings.append(
                    Finding(
                        id="updates:linux:needrestart-services",
                        category="updates",
                        severity=Severity.MEDIUM,
                        title=f"{len(services)} service(s) using outdated libraries (needrestart)",
                        detail=f"Services needing restart: {preview}{suffix}",
                        remediation=remed,
                        source="needrestart",
                    )
                )
            return "needrestart"

    if which("needs-restarting"):
        res = run_cmd(["needs-restarting", "-s"], timeout=15)
        if not res.not_found and not res.timed_out and res.returncode == 0:
            services = _parse_needs_restarting_services(res.stdout or "")
            meta["needrestart"] = {"services": services}
            if services:
                preview = ", ".join(services[:10])
                suffix = f" (+{len(services) - 10})" if len(services) > 10 else ""
                remed = f"Restart affected services: sudo systemctl restart {' '.join(services[:6])}"
                if len(services) > 6:
                    remed += " (or run: sudo needs-restarting -s)"
                findings.append(
                    Finding(
                        id="updates:linux:needrestart-services",
                        category="updates",
                        severity=Severity.MEDIUM,
                        title=f"{len(services)} service(s) using outdated libraries (needs-restarting)",
                        detail=f"Services needing restart: {preview}{suffix}",
                        remediation=remed,
                        source="needs-restarting",
                    )
                )
            return "needs-restarting"

    return None


def _check_linux_updates() -> tuple[list[Finding], str, bool, dict]:
    findings: list[Finding] = []
    meta: dict = {}
    tools_used: list[str] = []
    pkg_checked = False

    if which("apt-get"):
        res = run_cmd(["apt-get", "-s", "upgrade"], timeout=25)
        if not (res.returncode != 0 and res.not_found):
            pkg_checked = True
            tools_used.append("apt-get -s upgrade")
            inst_lines = [line for line in res.stdout.splitlines() if line.startswith("Inst ")]
            sec_lines = [line for line in inst_lines if "security" in line.lower()]
            kept = _parse_apt_kept_back(res.stdout)
            meta["pending_total"] = len(inst_lines)
            meta["pending_security"] = len(sec_lines)
            if kept:
                meta["apt_kept_back"] = kept
            if sec_lines:
                pkgs = ", ".join(line.split()[1] for line in sec_lines[:8] if len(line.split()) > 1)
                findings.append(
                    Finding(
                        id="updates:apt:security",
                        category="updates",
                        severity=Severity.HIGH,
                        title=f"{len(sec_lines)} pending apt security update(s)",
                        detail=f"Examples: {pkgs}",
                        remediation="Run: sudo apt update && sudo apt upgrade",
                        source="apt-get -s upgrade",
                    )
                )
            elif inst_lines:
                pkgs = ", ".join(line.split()[1] for line in inst_lines[:8] if len(line.split()) > 1)
                findings.append(
                    Finding(
                        id="updates:apt:general",
                        category="updates",
                        severity=Severity.LOW,
                        title=f"{len(inst_lines)} apt package(s) pending upgrade",
                        detail=f"Examples: {pkgs}",
                        remediation="Schedule: sudo apt update && sudo apt upgrade",
                        source="apt-get -s upgrade",
                    )
                )
            if kept:
                findings.append(
                    Finding(
                        id="updates:apt:kept-back",
                        category="updates",
                        severity=Severity.LOW,
                        title=f"{len(kept)} apt package(s) kept back (may include kernel/security upgrades)",
                        detail=", ".join(kept[:12]),
                        remediation="Inspect with 'apt list --upgradable' and apply via: sudo apt full-upgrade",
                        source="apt-get -s upgrade",
                    )
                )

    elif which("dnf"):
        res = run_cmd(["dnf", "-q", "check-update"], timeout=30)
        pkg_checked = True
        tools_used.append("dnf check-update")
        # dnf check-update exits 100 when updates are available
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith("Last metadata")]
        meta["pending_total"] = len(lines)
        if res.returncode == 100 and lines:
            findings.append(
                Finding(
                    id="updates:dnf:pending",
                    category="updates",
                    severity=Severity.MEDIUM,
                    title=f"{len(lines)} dnf update(s) available",
                    detail="\n".join(lines[:10]),
                    remediation="Run: sudo dnf upgrade --refresh",
                    source="dnf check-update",
                )
            )

    elif which("apk"):
        res = run_cmd(["apk", "version", "-l", "<"], timeout=20)
        pkg_checked = True
        tools_used.append("apk version")
        lines = [ln.strip() for ln in res.stdout.splitlines() if "<" in ln]
        meta["pending_total"] = len(lines)
        if lines:
            findings.append(
                Finding(
                    id="updates:apk:pending",
                    category="updates",
                    severity=Severity.MEDIUM,
                    title=f"{len(lines)} outdated apk package(s)",
                    detail="\n".join(lines[:10]),
                    remediation="Run: apk upgrade",
                    source="apk version",
                )
            )

    elif which("pacman"):
        res = run_cmd(["pacman", "-Qu"], timeout=15)
        if not res.not_found and not res.timed_out:
            pkg_checked = True
            tools_used.append("pacman -Qu")
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
            meta["pending_total"] = len(lines)
            if lines:
                findings.append(
                    Finding(
                        id="updates:pacman:pending",
                        category="updates",
                        severity=Severity.MEDIUM,
                        title=f"{len(lines)} pacman package(s) pending upgrade",
                        detail="\n".join(lines[:10]),
                        remediation="Run: sudo pacman -Syu",
                        source="pacman -Qu",
                    )
                )

    if _check_linux_firmware_updates(findings, meta):
        tools_used.append("fwupdmgr")
        pkg_checked = True

    nr_tool = _check_linux_needrestart(findings, meta)
    if nr_tool:
        tools_used.append(nr_tool)
        pkg_checked = True

    return findings, " + ".join(tools_used) or "none", pkg_checked, meta


_WINGET_EXPLICIT_TAG = " [explicit]"


def _parse_winget_upgrades(stdout: str) -> list[str]:
    """Return one line per upgradable package listed by `winget upgrade`, in any display language.

    winget prints one or more fixed-width tables (header, dashed separator, rows), mixed with
    localized messages such as "3 upgrades available." or the explicit-targeting notice. A row
    counts only if it is aligned on the header columns (ID and Source columns start where the
    header says), so message lines are never counted as packages. Rows of a table announced by
    the explicit-targeting notice are tagged " [explicit]": `winget upgrade --all` skips them.
    """
    lines = [ln.rstrip() for ln in stdout.replace("\r", "").splitlines()]
    upgrades: list[str] = []
    explicit = False
    i = 0
    while i < len(lines):
        line = lines[i]
        is_sep = line.count("-") >= 5 and set(line.strip()) <= {"-"}
        if not (is_sep and i > 0 and lines[i - 1].strip()):
            if "explicit" in line.lower():  # EN "explicit targeting" / FR "ciblage explicite"
                explicit = True
            i += 1
            continue
        cols = [m.start() for m in re.finditer(r"\S+", lines[i - 1])]
        j = i + 1
        while j < len(lines) and lines[j].strip():
            row = lines[j]
            if len(cols) >= 4:
                id_col, src_col = cols[1], cols[-1]
                aligned = all(
                    len(row) > c and row[c - 1] == " " and row[c] != " " for c in (id_col, src_col)
                )
                if aligned:
                    upgrades.append(row.strip() + (_WINGET_EXPLICIT_TAG if explicit else ""))
            j += 1
        i = j
    return upgrades


_CHECK_WINDOWS_UPDATES_PS_CMD = (
    "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3 "
    "HotFixID, Description, @{Name='InstalledOn';Expression={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}else{''}}} "
    "| ConvertTo-Json -Compress"
)


def _check_windows_updates(cfg: dict) -> tuple[list[Finding], str, bool, dict]:
    findings: list[Finding] = []
    meta: dict = {}
    tools: list[str] = []
    max_age_days = int(cfg.get("windows_hotfix_max_age_days", 45))

    ps_exe = which("powershell") or which("pwsh")
    # Get-HotFix (~7s) and winget upgrade (~7s) are independent: run them concurrently.
    prefetch: list[tuple[list[str], int]] = []
    if ps_exe:
        prefetch.append(([ps_exe, "-NoProfile", "-NonInteractive", "-Command", _CHECK_WINDOWS_UPDATES_PS_CMD], 20))
    if cfg.get("check_winget", True) and which("winget"):
        prefetch.append((["winget", "upgrade", "--accept-source-agreements", "--disable-interactivity"], 25))
    prefetch_cmds(prefetch)
    if ps_exe:
        tools.append("Get-HotFix")
        ps_cmd = _CHECK_WINDOWS_UPDATES_PS_CMD
        res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd], timeout=20)
        if res.returncode == 0 and res.stdout.strip():
            try:
                raw = json.loads(res.stdout.strip())
                items = raw if isinstance(raw, list) else [raw]
                meta["recent_hotfixes"] = items
                dates = [it.get("InstalledOn") for it in items if it.get("InstalledOn")]
                if dates:
                    latest_dt = datetime.strptime(dates[0], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - latest_dt).days
                    meta["latest_hotfix_age_days"] = age_days
                    if age_days > max_age_days:
                        findings.append(
                            Finding(
                                id="updates:windows:hotfix-stale",
                                category="updates",
                                severity=Severity.MEDIUM,
                                title=f"Latest Windows hotfix is {age_days} days old",
                                detail=f"Latest KB: {items[0].get('HotFixID', '?')} on {dates[0]} (threshold: {max_age_days}d).",
                                remediation="Check Windows Update in Settings or via PSWindowsUpdate.",
                                source="Get-HotFix",
                            )
                        )
            except (json.JSONDecodeError, ValueError):
                pass

    if cfg.get("check_winget", True) and which("winget"):
        res = run_cmd(
            ["winget", "upgrade", "--accept-source-agreements", "--disable-interactivity"],
            timeout=25,
        )
        if not res.not_found:
            tools.append("winget")
        if not res.not_found and not res.timed_out and res.returncode == 0:
            upgrades = _parse_winget_upgrades(res.stdout)
            meta["winget_upgradable_count"] = len(upgrades)
            if upgrades:
                explicit_ids = [
                    u[: -len(_WINGET_EXPLICIT_TAG)].split()[-4] for u in upgrades if u.endswith(_WINGET_EXPLICIT_TAG)
                ]
                remed = "Run: winget upgrade --all (after review)."
                if explicit_ids:
                    remed += " Packages tagged [explicit] are skipped by --all: " + "; ".join(
                        f"winget upgrade --id {pid}" for pid in explicit_ids[:5]
                    )
                findings.append(
                    Finding(
                        id="updates:windows:winget",
                        category="updates",
                        severity=Severity.LOW,
                        title=f"{len(upgrades)} winget application(s) pending upgrade",
                        detail="\n".join(upgrades[:8]),
                        remediation=remed,
                        source="winget upgrade",
                    )
                )

    return findings, " + ".join(tools) or "none", bool(tools), meta


def _parse_kernel_ver_tuple(ver_str: str) -> tuple[tuple[int, ...], str]:
    """Extract numeric version tuple and flavor suffix (e.g. '-generic') from kernel release."""
    m = re.match(r"^(\d+(?:\.\d+)*(?:-\d+)?)(.*)$", ver_str.strip())
    if not m:
        return (), ""
    nums = tuple(int(tok) for tok in re.findall(r"\d+", m.group(1)))
    return nums, m.group(2).strip().lower()


def _check_linux_kernel_mismatch(running_release: str, boot_files: list[str]) -> tuple[bool, str]:
    """Detect whether /boot holds a newer installed kernel than the currently running kernel."""
    run_nums, run_flavor = _parse_kernel_ver_tuple(running_release)
    if not run_nums:
        return False, ""

    candidates: list[tuple[tuple[int, ...], str]] = []
    for raw_name in boot_files:
        base = os.path.basename(raw_name.strip())
        if not base.startswith("vmlinuz-"):
            continue
        kver = base[len("vmlinuz-"):]
        nums, flavor = _parse_kernel_ver_tuple(kver)
        if not nums:
            continue
        if run_flavor and flavor and flavor != run_flavor:
            continue
        candidates.append((nums, kver))

    if not candidates:
        return False, ""
    latest_nums, latest_ver = max(candidates, key=lambda x: x[0])
    if latest_nums > run_nums:
        return True, f"Running kernel {running_release} is older than installed kernel {latest_ver} in /boot."
    return False, ""


def _check_linux_reboot() -> tuple[bool, str]:
    for flag_str, pkgs_str in [
        ("/run/reboot-required", "/run/reboot-required.pkgs"),
        ("/var/run/reboot-required", "/var/run/reboot-required.pkgs"),
    ]:
        if os.path.lexists(flag_str) or Path(flag_str).exists():
            pkgs_file = Path(pkgs_str)
            detail = f"File {flag_str} is present."
            if pkgs_file.is_file():
                try:
                    pkgs = [
                        line.strip()
                        for line in pkgs_file.read_text(encoding="utf-8", errors="replace").splitlines()
                        if line.strip()
                    ]
                    if pkgs:
                        preview = ", ".join(pkgs[:10])
                        suffix = f" (+{len(pkgs) - 10})" if len(pkgs) > 10 else ""
                        detail = f"Triggering packages: {preview}{suffix}"
                except OSError:
                    pass
            else:
                try:
                    txt = Path(flag_str).read_text(encoding="utf-8", errors="replace").strip()
                    if txt:
                        detail = txt.splitlines()[0][:140]
                except OSError:
                    pass
            return True, detail

    # Fallback: check if a newer kernel exists in /boot than currently running (catches systems
    # without update-notifier-common or after /run/reboot-required is absent/stale).
    try:
        running = os.uname().release
        boot_dir = Path("/boot")
        if boot_dir.is_dir():
            boot_names = [p.name for p in boot_dir.iterdir() if p.name.startswith("vmlinuz-")]
            mismatch, reason = _check_linux_kernel_mismatch(running, boot_names)
            if mismatch:
                return True, reason
    except (OSError, AttributeError):
        pass

    # RHEL / Fedora fallback
    if which("needs-restarting"):
        nres = run_cmd(["needs-restarting", "-r"], timeout=6)
        if not nres.not_found and nres.returncode == 1:
            return True, "needs-restarting -r reported core libraries/kernel updated; reboot required."

    return False, ""


def _split_pending_file_ops(val) -> tuple[int, int]:
    """Count (renames, deletes) in a PendingFileRenameOperations REG_MULTI_SZ value.

    The value is a flat list of (source, destination) pairs; an empty destination means
    "delete source at next boot". Only renames replace files, as updaters do for in-use files.
    """
    items = list(val) if isinstance(val, (list, tuple)) else [str(val or "")]
    renames = deletes = 0
    for i in range(0, len(items) - 1, 2):
        src, dst = str(items[i] or ""), str(items[i + 1] or "")
        if not src:
            continue
        if dst:
            renames += 1
        else:
            deletes += 1
    if len(items) % 2 == 1 and items[-1]:
        deletes += 1
    return renames, deletes


def _check_windows_reboot() -> tuple[bool, str, list[str]]:
    import winreg  # type: ignore[import-not-found]

    reasons: list[str] = []
    notes: list[str] = []
    checks = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", "Windows Update RebootRequired"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", "CBS RebootPending"),
    ]
    for hive, subkey, label in checks:
        try:
            with winreg.OpenKey(hive, subkey):
                reasons.append(label)
        except FileNotFoundError:
            pass
        except PermissionError:
            notes.append(f"Access denied to {label}")

    try:
        sm_key = r"SYSTEM\CurrentControlSet\Control\Session Manager"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sm_key) as key:
            val, _ = winreg.QueryValueEx(key, "PendingFileRenameOperations")
            renames, deletes = _split_pending_file_ops(val)
            if renames:
                reasons.append(f"PendingFileRenameOperations ({renames} file replacement(s))")
            elif deletes:
                # Delete-only entries (e.g. Gaming Services re-queues "*.dll.0" at every boot) do not
                # mean an update is waiting to be applied: report them without a reboot alert.
                notes.append(f"PendingFileRenameOperations holds {deletes} delete-only entry(s), ignored")
    except FileNotFoundError:
        pass
    except PermissionError:
        notes.append("Access denied to PendingFileRenameOperations")

    return bool(reasons), ", ".join(reasons), notes


def _check_macos_updates() -> tuple[list[Finding], str, bool, dict, bool, str]:
    findings: list[Finding] = []
    meta: dict = {}
    tools: list[str] = []
    reboot_required = False
    reboot_detail = ""

    if which("softwareupdate"):
        tools.append("softwareupdate")
        res = run_cmd(["softwareupdate", "-l", "--no-scan"], timeout=15)
        if not res.not_found and not res.timed_out:
            pending_labels = [
                ln.strip()
                for ln in (res.stdout + "\n" + res.stderr).splitlines()
                if ln.strip().startswith("* Label:") or ln.strip().startswith("Title:")
            ]
            meta["macos_pending_updates"] = len(pending_labels)
            if pending_labels:
                findings.append(
                    Finding(
                        id="updates:macos:softwareupdate",
                        category="updates",
                        severity=Severity.HIGH,
                        title=f"{len(pending_labels)} pending macOS Software Update(s)",
                        detail="\n".join(pending_labels[:6]),
                        remediation="Install pending macOS updates via System Settings or softwareupdate -i -a.",
                        source="softwareupdate",
                    )
                )
            if "restart" in (res.stdout + "\n" + res.stderr).lower() and pending_labels:
                reboot_required = True
                reboot_detail = "Pending macOS update requires a system restart."

    if which("brew"):
        tools.append("brew")
        bres = run_cmd(["brew", "outdated", "--quiet"], timeout=20)
        if not bres.not_found and not bres.timed_out and bres.returncode == 0:
            outdated = [ln.strip() for ln in bres.stdout.splitlines() if ln.strip()]
            meta["brew_outdated_count"] = len(outdated)
            if outdated:
                findings.append(
                    Finding(
                        id="updates:brew:outdated",
                        category="updates",
                        severity=Severity.LOW,
                        title=f"{len(outdated)} Homebrew package(s) pending upgrade",
                        detail=", ".join(outdated[:12]),
                        remediation="Run brew upgrade to update outdated Homebrew packages.",
                        source="brew outdated",
                    )
                )

    return findings, " + ".join(tools) or "none", bool(tools), meta, reboot_required, reboot_detail


_NODE_VER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?")


def _parse_node_version(raw: str) -> tuple[tuple[int, int, int], str] | None:
    """Parse `node -v` output into ((major, minor, patch), prerelease)."""
    m = _NODE_VER_RE.search(raw or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), (m.group(4) or "")


def _is_node_cve_2026_143945_vulnerable(ver: tuple[int, int, int], prerelease: str) -> bool:
    """True when Node.js is affected by CVE-2026-143945 (V8 JSON.parse Use-After-Free RCE)."""
    major = ver[0]
    if major == 26 and ver < (26, 15, 1):
        return True
    if ver == (27, 0, 0) and prerelease:
        m = re.match(r"^alpha\.0\.(\d+)(?:\.(\d+))?$", prerelease.lower())
        if m:
            n = int(m.group(1))
            tail = int(m.group(2)) if m.group(2) is not None else 0
            return (n, tail) <= (3, 0)
    return False


def _audit_local_runtimes(findings: list[Finding], meta: dict) -> list[str]:
    """Audit locally installed runtimes (Node.js CVE-2026-143945 & EOL, Python, PHP, Go)."""
    checked: list[str] = []
    runtimes: list[dict[str, str]] = []

    if which("node"):
        nres = run_cmd(["node", "-v"], timeout=4)
        raw_node = (nres.stdout or nres.stderr).strip()
        parsed_node = _parse_node_version(raw_node) if nres.returncode == 0 else None
        if parsed_node is not None:
            checked.append("node -v")
            ver, prerelease = parsed_node
            ver_label = f"{ver[0]}.{ver[1]}.{ver[2]}" + (f"-{prerelease}" if prerelease else "")
            if _is_node_cve_2026_143945_vulnerable(ver, prerelease):
                runtimes.append({"name": "Node.js", "version": ver_label, "status": "Vulnerable"})
                upgrade_cmd = (
                    "winget upgrade --id OpenJS.NodeJS -e"
                    if os.name == "nt"
                    else "nvm install 26.15.1 (or upgrade via OS package manager / nodejs.org)"
                )
                findings.append(
                    Finding(
                        id="updates:runtime:node-cve-2026-143945",
                        category="updates",
                        severity=Severity.CRITICAL,
                        title=f"Node.js {ver_label} vulnerable to CVE-2026-143945 (JSON.parse RCE)",
                        detail=(
                            f"Local `node -v` reports v{ver_label}. Node.js 26.x < 26.15.1 and 27.0.0-alpha <= alpha.0.3.0 "
                            "contain a critical V8 JSON.parse() Use-After-Free memory corruption flaw (CVSS 9.8); "
                            "wrapping JSON.parse() in try/catch does NOT prevent corruption."
                        ),
                        remediation=f"Upgrade immediately to Node.js >= 26.15.1 (or 27.0.0-alpha.0.4.0+): {upgrade_cmd}",
                        source="node -v",
                    )
                )
            elif ver[0] <= 20 or ver[0] in {21, 23, 25}:
                runtimes.append({"name": "Node.js", "version": ver_label, "status": "EOL"})
                upgrade_cmd = (
                    "winget upgrade --id OpenJS.NodeJS.LTS -e"
                    if os.name == "nt"
                    else "nvm install --lts (or upgrade via OS package manager / nodejs.org)"
                )
                findings.append(
                    Finding(
                        id="updates:runtime:node-eol",
                        category="updates",
                        severity=Severity.HIGH,
                        title=f"End-of-Life Node.js runtime detected (v{ver_label})",
                        detail=f"Node.js {ver[0]}.x no longer receives security patches.",
                        remediation=f"Upgrade to a supported Node.js LTS line (22.x / 24.x / 26.x): {upgrade_cmd}",
                        source="node -v",
                    )
                )
            else:
                runtimes.append({"name": "Node.js", "version": ver_label, "status": "Supported"})

    py_ver = sys.version_info[:3]
    py_label = f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}"
    checked.append("python")
    if sys.version_info[:2] < (3, 11):
        runtimes.append({"name": "Python", "version": py_label, "status": "EOL"})
        findings.append(
            Finding(
                id="updates:runtime:python-eol",
                category="updates",
                severity=Severity.MEDIUM,
                title=f"End-of-Life Python runtime detected ({py_label})",
                detail=f"Python {py_ver[0]}.{py_ver[1]} has reached End-of-Life and no longer receives security fixes.",
                remediation="Upgrade to Python 3.11+ from https://www.python.org/downloads/ or your OS package manager.",
                source="sys.version_info",
            )
        )
    else:
        runtimes.append({"name": "Python", "version": py_label, "status": "Supported"})

    if which("php"):
        pres = run_cmd(["php", "-v"], timeout=4)
        pm = re.search(r"PHP\s+(\d+)\.(\d+)\.(\d+)", pres.stdout or "")
        if pres.returncode == 0 and pm:
            checked.append("php -v")
            pver = (int(pm.group(1)), int(pm.group(2)), int(pm.group(3)))
            plabel = f"{pver[0]}.{pver[1]}.{pver[2]}"
            if pver[:2] < (8, 2):
                runtimes.append({"name": "PHP", "version": plabel, "status": "EOL"})
                findings.append(
                    Finding(
                        id="updates:runtime:php-eol",
                        category="updates",
                        severity=Severity.HIGH,
                        title=f"End-of-Life PHP runtime detected ({plabel})",
                        detail=f"PHP {pver[0]}.{pver[1]} is End-of-Life and unpatched against known CVEs.",
                        remediation="Upgrade to a supported PHP release (8.2+).",
                        source="php -v",
                    )
                )
            else:
                runtimes.append({"name": "PHP", "version": plabel, "status": "Supported"})

    if which("go"):
        gres = run_cmd(["go", "version"], timeout=4)
        gm = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", gres.stdout or "")
        if gres.returncode == 0 and gm:
            checked.append("go version")
            gver = (int(gm.group(1)), int(gm.group(2)), int(gm.group(3) or 0))
            glabel = f"{gver[0]}.{gver[1]}.{gver[2]}"
            if gver[:2] < (1, 24):
                runtimes.append({"name": "Go", "version": glabel, "status": "EOL"})
                findings.append(
                    Finding(
                        id="updates:runtime:go-eol",
                        category="updates",
                        severity=Severity.MEDIUM,
                        title=f"End-of-Life Go toolchain detected ({glabel})",
                        detail=f"Go {gver[0]}.{gver[1]} no longer receives upstream security releases.",
                        remediation="Upgrade Go to a currently supported minor release from https://go.dev/dl/.",
                        source="go version",
                    )
                )
            else:
                runtimes.append({"name": "Go", "version": glabel, "status": "Supported"})

    meta["runtimes"] = runtimes
    return checked


def run_check(config: dict) -> CheckResult:
    """Check pending OS updates, package upgrades, and pending reboot flags."""
    upd_cfg = config.get("updates", {})
    reboot_required = False
    reboot_detail = ""
    reg_notes: list[str] = []

    if os.name == "nt":
        findings, tool_used, available, meta = _check_windows_updates(upd_cfg)
        reboot_required, reboot_detail, reg_notes = _check_windows_reboot()
    elif sys.platform == "darwin":
        findings, tool_used, available, meta, reboot_required, reboot_detail = _check_macos_updates()
    else:
        findings, tool_used, available, meta = _check_linux_updates()
        if sys.platform.startswith("linux"):
            reboot_required, reboot_detail = _check_linux_reboot()

    runtime_tools = _audit_local_runtimes(findings, meta)
    if runtime_tools:
        available = True
        tool_used = f"{tool_used} + {' + '.join(runtime_tools)}" if tool_used != "none" else " + ".join(runtime_tools)

    meta["reboot_required"] = reboot_required
    if reboot_required:
        findings.append(
            Finding(
                id="updates:reboot-required",
                category="updates",
                severity=Severity.MEDIUM,
                title="System reboot required to finish updates",
                detail=reboot_detail,
                remediation="Reboot the machine to complete pending OS or kernel updates.",
                source="os-reboot-flag",
            )
        )
    info_notes = [n for n in reg_notes if not n.startswith("Access denied")]
    if info_notes:
        meta["reboot_notes"] = info_notes
    for note in reg_notes:
        if note in info_notes:
            continue
        findings.append(
            Finding(
                id=f"updates:perm:{note}",
                category="updates",
                severity=Severity.INFO,
                title="Partial reboot status check",
                detail=note,
                remediation="Run with elevated privileges to read all Windows Update reboot flags.",
                source="winreg",
            )
        )

    if not available and not findings:
        return CheckResult(
            name="updates",
            category="updates",
            status=Severity.INFO,
            summary="No supported package manager detected",
            tool_used=tool_used,
            available=False,
            findings=findings,
            metadata=meta,
        )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    if findings:
        summary = "; ".join(f.title for f in findings[:2])
    else:
        summary = "System is up to date per checked sources"

    return CheckResult(
        name="updates",
        category="updates",
        status=status,
        summary=summary,
        tool_used=tool_used,
        available=True,
        findings=findings,
        metadata=meta,
    )
