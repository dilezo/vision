"""Runtime & service health check: failed units, active IDS (CrowdSec/Fail2ban/Defender), auth failures."""

from __future__ import annotations

import json
import os
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which
from vision_core.win_trust import (
    TRUSTED_SIGNATURES,
    enumerate_windows_processes,
    is_suspicious_exec_path,
    is_windows_system_path,
    verify_file_signature,
    verify_linux_binary_origin,
)


_SUDO_FAIL_RE = re.compile(r"sudo:.*authentication failure|incorrect password attempts", re.IGNORECASE)
_JOURNAL_BANNER_RE = re.compile(r"^--\s+(?:No entries|Logs begin|Journal begins|Boot\b)", re.IGNORECASE)
_KERNEL_PANIC_TOKENS = ("kernel panic", "oops:", "machine check exception")


def _safe_id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_")[:48] or "item"


def _safe_nonneg_int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _normalize_service_entry(item: object) -> dict[str, str] | None:
    if isinstance(item, dict):
        raw_name = (
            item.get("name")
            or item.get("Name")
            or item.get("ServiceName")
            or item.get("service_name")
            or item.get("service")
        )
        if not raw_name:
            props = item.get("Properties")
            if isinstance(props, list) and props:
                first = props[0]
                raw_name = first.get("Value") if isinstance(first, dict) else first
        if not raw_name:
            raw_msg = item.get("Message") or item.get("message") or ""
            raw_name = str(raw_msg).splitlines()[0] if str(raw_msg).strip() else "unknown"
        name = (str(raw_name).splitlines()[0].strip()[:80] if str(raw_name).strip() else "unknown")
        raw_time = item.get("time") or item.get("Time") or item.get("TimeCreated") or ""
        return {"name": name, "time": str(raw_time).strip()[:64]}
    if isinstance(item, str) and item.strip():
        return {"name": item.splitlines()[0].strip()[:80], "time": ""}
    return None


def _summarize_windows_security_events(payload: str | dict | list) -> dict:
    """Parse 24h PowerShell Get-WinEvent JSON output into normalized counts and safe service entries."""
    result: dict = {
        "log_cleared": 0,
        "crashes_24h": 0,
        "new_services": [],
        "defender_alerts_24h": 0,
        "account_changes_24h": 0,
    }
    data: object = payload
    if isinstance(payload, str):
        stripped = payload.strip()
        if not stripped:
            return result
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return result

    if data is None:
        return result

    summary_keys = {
        "log_cleared",
        "crashes_24h",
        "new_services",
        "defender_alerts_24h",
        "account_changes_24h",
        "LogCleared",
        "Crashes",
        "NewServices",
        "DefenderAlerts",
        "AccountChanges",
    }
    if isinstance(data, dict) and any(k in data for k in summary_keys):
        result["log_cleared"] = _safe_nonneg_int(
            data.get("log_cleared") if "log_cleared" in data else data.get("LogCleared")
        )
        result["crashes_24h"] = _safe_nonneg_int(
            data.get("crashes_24h") if "crashes_24h" in data else data.get("Crashes")
        )
        result["defender_alerts_24h"] = _safe_nonneg_int(
            data.get("defender_alerts_24h") if "defender_alerts_24h" in data else data.get("DefenderAlerts")
        )
        result["account_changes_24h"] = _safe_nonneg_int(
            data.get("account_changes_24h") if "account_changes_24h" in data else data.get("AccountChanges")
        )
        raw_svcs = data.get("new_services") if "new_services" in data else data.get("NewServices")
        if isinstance(raw_svcs, dict):
            raw_svcs = [raw_svcs]
        if isinstance(raw_svcs, list):
            for entry in raw_svcs:
                if len(result["new_services"]) >= 5:
                    break
                norm = _normalize_service_entry(entry)
                if norm is not None:
                    result["new_services"].append(norm)
        return result

    events: list = []
    if isinstance(data, dict):
        if "events" in data or "Events" in data:
            raw_ev = data.get("events") if "events" in data else data.get("Events")
            if isinstance(raw_ev, list):
                events = raw_ev
            elif isinstance(raw_ev, dict):
                events = [raw_ev]
        else:
            events = [data]
    elif isinstance(data, list):
        events = data

    for ev in events:
        if not isinstance(ev, dict):
            continue
        raw_id = ev.get("Id") if ev.get("Id") is not None else ev.get("id")
        if isinstance(raw_id, bool) or raw_id is None:
            continue
        try:
            ev_id = int(raw_id)
        except (TypeError, ValueError):
            continue
        log_name = str(ev.get("LogName") or ev.get("log_name") or ev.get("Log") or "").strip().lower()

        if (ev_id == 1102 and (not log_name or "security" in log_name)) or (
            ev_id == 104 and (not log_name or "system" in log_name)
        ):
            result["log_cleared"] += 1
        elif ev_id in (41, 1001) and (not log_name or "system" in log_name):
            result["crashes_24h"] += 1
        elif ev_id == 7045 and (not log_name or "system" in log_name):
            if len(result["new_services"]) < 5:
                norm = _normalize_service_entry(ev)
                if norm is not None:
                    result["new_services"].append(norm)
        elif ev_id in (1116, 5001) and (not log_name or "defender" in log_name):
            result["defender_alerts_24h"] += 1
        elif ev_id in (4720, 4732) and (not log_name or "security" in log_name):
            result["account_changes_24h"] += 1

    return result


def _summarize_linux_journal_crit(journal_stdout: str, dmesg_stdout: str, sudo_auth_text: str) -> dict:
    """Summarize Linux 24h critical journal entries, dmesg panic/oops lines, and sudo auth failures."""
    crit_all: list[str] = []
    for raw in (journal_stdout or "").splitlines():
        line = raw.strip()
        if not line or _JOURNAL_BANNER_RE.match(line):
            continue
        crit_all.append(line[:200])

    kernel_panic_lines: list[str] = []
    for raw in (dmesg_stdout or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if any(tok in low for tok in _KERNEL_PANIC_TOKENS):
            kernel_panic_lines.append(line[:200])

    sudo_failures = 0
    for raw in (sudo_auth_text or "").splitlines():
        if _SUDO_FAIL_RE.search(raw):
            sudo_failures += 1

    return {
        "crit_lines": crit_all[:5],
        "crit_count": len(crit_all),
        "kernel_panic_lines": kernel_panic_lines[:20],
        "sudo_failures": sudo_failures,
    }


def _path_basename(path_str: str) -> str:
    """Extract filename from a Windows or POSIX path without relying on host os.sep."""
    cleaned = (path_str or "").strip().strip('"').replace("\\", "/").rstrip("/")
    if not cleaned:
        return "unknown"
    return cleaned.rsplit("/", 1)[-1] or "unknown"


def _extract_sysmon_fields(ev: dict, ev_id: int) -> dict[str, object]:
    """Extract normalized Sysmon event fields from direct keys, EventData, Xml, Message, or Properties."""
    fields: dict[str, object] = {}

    def _set_if_missing(key: str, val: object) -> None:
        k_low = key.lower()
        if k_low not in fields and val is not None and str(val).strip() != "":
            fields[k_low] = val

    for k, v in ev.items():
        if k.lower() not in {"id", "eventid", "event_id", "message", "xml", "properties", "eventdata", "data"}:
            _set_if_missing(k, v)

    for nested_key in ("EventData", "eventdata", "Data", "data"):
        nested = ev.get(nested_key)
        if isinstance(nested, dict):
            for k, v in nested.items():
                _set_if_missing(str(k), v)

    xml_raw = ev.get("Xml") or ev.get("xml")
    if isinstance(xml_raw, str) and "<" in xml_raw:
        try:
            root = ET.fromstring(xml_raw)
            for elem in root.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag == "Data":
                    name = elem.attrib.get("Name")
                    if name and elem.text is not None:
                        _set_if_missing(name, elem.text.strip())
        except ET.ParseError:
            pass

    msg_raw = ev.get("Message") or ev.get("message")
    if isinstance(msg_raw, str) and msg_raw.strip():
        for raw_line in msg_raw.splitlines():
            if ":" not in raw_line:
                continue
            key_part, _, val_part = raw_line.partition(":")
            key_clean = key_part.strip()
            if key_clean and " " not in key_clean:
                _set_if_missing(key_clean, val_part.strip())

    props = ev.get("Properties") if "Properties" in ev else ev.get("properties")
    if isinstance(props, list) and props:
        prop_vals = [p.get("Value") if isinstance(p, dict) else p for p in props]
        prop_maps = {
            1: {4: "Image", 10: "CommandLine"},
            7: {4: "Image", 5: "ImageLoaded", 12: "Signed"},
            10: {5: "SourceImage", 8: "TargetImage"},
        }
        for idx, field_name in prop_maps.get(ev_id, {}).items():
            if idx < len(prop_vals):
                _set_if_missing(field_name, prop_vals[idx])

    return fields


def _parse_sysmon_events(payload: str | list | dict) -> dict:
    """Parse 24h Sysmon Event 1/7/10 JSON/dict output into high-fidelity alert counts and bounded samples."""
    result: dict = {
        "lsass_access": 0,
        "lsass_access_items": [],
        "temp_exec": 0,
        "temp_exec_items": [],
        "unsigned_dll": 0,
        "unsigned_dll_items": [],
        "alerts_24h": 0,
    }
    data: object = payload
    if isinstance(payload, str):
        stripped = payload.strip()
        if not stripped:
            return result
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return result

    if data is None:
        return result

    if isinstance(data, dict) and not any(k in data for k in ("Id", "id", "EventID", "event_id", "events", "Events")):
        if any(k in data for k in ("lsass_access", "temp_exec", "unsigned_dll")):
            result["lsass_access"] = _safe_nonneg_int(data.get("lsass_access"))
            result["temp_exec"] = _safe_nonneg_int(data.get("temp_exec"))
            result["unsigned_dll"] = _safe_nonneg_int(data.get("unsigned_dll"))
            for list_key in ("lsass_access_items", "temp_exec_items", "unsigned_dll_items"):
                raw_items = data.get(list_key)
                if isinstance(raw_items, list):
                    result[list_key] = [str(x)[:160] for x in raw_items[:5] if x is not None and str(x).strip()]
            result["alerts_24h"] = result["lsass_access"] + result["temp_exec"] + result["unsigned_dll"]
            return result

    events: list = []
    if isinstance(data, dict):
        if "events" in data or "Events" in data:
            raw_ev = data.get("events") if "events" in data else data.get("Events")
            if isinstance(raw_ev, list):
                events = raw_ev
            elif isinstance(raw_ev, dict):
                events = [raw_ev]
        else:
            events = [data]
    elif isinstance(data, list):
        events = data

    for ev in events:
        if not isinstance(ev, dict):
            continue
        raw_id = (
            ev.get("Id")
            if ev.get("Id") is not None
            else ev.get("id")
            if ev.get("id") is not None
            else ev.get("EventID")
            if ev.get("EventID") is not None
            else ev.get("event_id")
        )
        if isinstance(raw_id, bool) or raw_id is None:
            continue
        try:
            ev_id = int(raw_id)
        except (TypeError, ValueError):
            continue

        if ev_id not in (1, 7, 10):
            continue

        fields = _extract_sysmon_fields(ev, ev_id)

        if ev_id == 10:
            target_image = str(fields.get("targetimage") or "").strip()
            target_low = target_image.replace("/", "\\").lower()
            if target_low.endswith("\\lsass.exe") or target_low == "lsass.exe":
                result["lsass_access"] += 1
                if len(result["lsass_access_items"]) < 5:
                    src_base = _path_basename(str(fields.get("sourceimage") or ""))
                    result["lsass_access_items"].append(f"{src_base} -> {target_image}"[:160])

        elif ev_id == 1:
            image = str(fields.get("image") or "").strip()
            cmd = str(fields.get("commandline") or "").strip()
            img_low = image.lower()
            cmd_low = cmd.lower()
            if (
                "\\temp\\" in img_low
                or "\\appdata\\local\\temp\\" in img_low
                or "\\temp\\" in cmd_low
                or "\\appdata\\local\\temp\\" in cmd_low
            ):
                result["temp_exec"] += 1
                if len(result["temp_exec_items"]) < 5:
                    if "\\temp\\" in img_low or "\\appdata\\local\\temp\\" in img_low:
                        desc = image
                    elif image:
                        desc = f"{_path_basename(image)}: {cmd}"
                    else:
                        desc = cmd
                    result["temp_exec_items"].append(desc[:160])

        elif ev_id == 7:
            signed_raw = fields.get("signed")
            is_unsigned = False
            if isinstance(signed_raw, bool):
                is_unsigned = not signed_raw
            elif isinstance(signed_raw, str):
                is_unsigned = signed_raw.strip().lower() in {"false", "no"}
            if is_unsigned:
                result["unsigned_dll"] += 1
                if len(result["unsigned_dll_items"]) < 5:
                    img_loaded = str(fields.get("imageloaded") or "").strip()
                    proc_img = str(fields.get("image") or "").strip()
                    if img_loaded and proc_img:
                        desc = f"{img_loaded} (loaded by {_path_basename(proc_img)})"
                    else:
                        desc = img_loaded or proc_img or "unknown.dll"
                    result["unsigned_dll_items"].append(desc[:160])

    result["alerts_24h"] = result["lsass_access"] + result["temp_exec"] + result["unsigned_dll"]
    return result


def _parse_linux_sysmon_journal(stdout: str) -> dict:
    """Summarize journalctl output for sysmonforlinux over the last 24h."""
    lines: list[str] = []
    suspicious: list[str] = []
    susp_tokens = ("lsass", "/tmp/", "/dev/shm/", "/var/tmp/", "memfd:")
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line or _JOURNAL_BANNER_RE.match(line):
            continue
        lines.append(line[:200])
        low = line.lower()
        if any(tok in low for tok in susp_tokens):
            suspicious.append(line[:200])
    return {
        "total_events": len(lines),
        "suspicious_count": len(suspicious),
        "suspicious": suspicious[:5],
    }


def _detect_windows_sysmon() -> tuple[bool, bool, str]:
    """Passively detect Sysmon installation (winreg) and service state (sc/PowerShell)."""
    svc_candidates = ("Sysmon64", "Sysmon")
    reg_found_svc = ""
    try:
        import winreg  # type: ignore[import-not-found]

        for svc in svc_candidates:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}"):
                    reg_found_svc = svc
                    break
            except OSError:
                continue
    except ImportError:
        pass

    installed = bool(reg_found_svc)
    running = False
    svc_name = reg_found_svc or "Sysmon64"

    check_order = (reg_found_svc,) if reg_found_svc else svc_candidates
    if which("sc"):
        for svc in check_order:
            res = run_cmd(["sc", "query", svc], timeout=5)
            if res.returncode == 0:
                installed = True
                svc_name = svc
                if re.search(r":\s*4\b|\bRUNNING\b", res.stdout or "", re.IGNORECASE):
                    running = True
                break
    else:
        ps_exe = which("powershell") or which("pwsh")
        if ps_exe:
            ps_q = (
                "Get-Service -Name Sysmon64,Sysmon -ErrorAction SilentlyContinue | "
                "Select-Object -First 1 Name, Status | ConvertTo-Json -Compress"
            )
            res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_q], timeout=8)
            if res.returncode == 0 and res.stdout.strip():
                try:
                    info = json.loads(res.stdout.strip())
                    if isinstance(info, dict) and info.get("Name"):
                        installed = True
                        svc_name = str(info["Name"])
                        status_val = info.get("Status")
                        running = status_val == 4 or str(status_val).lower() == "running"
                except json.JSONDecodeError:
                    pass

    return installed, running, svc_name


def _is_allowlisted_proc(name: str, path: str, allowlist: list[str]) -> bool:
    """Return True if process name or path matches a configured entry in runtime.unsigned_allowlist."""
    if not allowlist:
        return False
    name_low = (name or "").lower()
    path_low = (path or "").replace("/", "\\").lower()
    for raw in allowlist:
        token = str(raw or "").strip().replace("/", "\\").lower()
        if not token:
            continue
        if token == name_low or token in path_low:
            return True
    return False


def _check_linux_runtime(config: dict) -> tuple[list[Finding], str, dict]:
    allowlist = list(config.get("runtime", {}).get("unsigned_allowlist", []) or [])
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

    # Visibility for auditd, optional ClamAV daemon, and Sysmon for Linux
    if which("systemctl"):
        ares = run_cmd(["systemctl", "is-active", "auditd"], timeout=5)
        if not ares.not_found:
            meta["auditd_active"] = (ares.returncode == 0 and ares.stdout.strip().lower() == "active")
    if which("clamd") or which("clamscan"):
        meta["clamav_installed"] = True

    sysmon_bin = which("sysmon")
    sysmon_running = False
    if which("systemctl"):
        sres = run_cmd(["systemctl", "is-active", "sysmon"], timeout=5)
        if not sres.not_found and sres.returncode == 0 and sres.stdout.strip().lower() == "active":
            sysmon_running = True
    sysmon_installed = bool(sysmon_bin) or sysmon_running
    sysmon_alerts_24h = 0

    if sysmon_running:
        tools.append("sysmon")
        sysmon_journal = ""
        if which("journalctl"):
            jsys = run_cmd(
                ["journalctl", "-u", "sysmon", "--since", "24 hours ago", "--no-pager", "-n", "50"],
                timeout=10,
            )
            if jsys.returncode == 0 and jsys.stdout:
                sysmon_journal = jsys.stdout
        parsed_sysmon = _parse_linux_sysmon_journal(sysmon_journal)
        sysmon_alerts_24h = parsed_sysmon["suspicious_count"]
        if sysmon_alerts_24h > 0:
            findings.append(
                Finding(
                    id="runtime:linux:sysmon-suspicious",
                    category="runtime",
                    severity=Severity.HIGH,
                    title=f"Sysmon for Linux flagged {sysmon_alerts_24h} suspicious event(s) in the last 24h",
                    detail=" | ".join(parsed_sysmon["suspicious"][:3]),
                    remediation="Inspect Sysmon for Linux logs with: journalctl -u sysmon --since '24 hours ago' --no-pager",
                    source="journalctl sysmon",
                )
            )
        else:
            findings.append(
                Finding(
                    id="runtime:linux:sysmon-active",
                    category="runtime",
                    severity=Severity.INFO,
                    title=f"Sysmon for Linux telemetry active ({parsed_sysmon['total_events']} event(s) in 24h sample)",
                    detail="Sysmon service is active on Linux; no suspicious patterns detected in recent journal entries.",
                    remediation="",
                    source="systemctl/journalctl",
                )
            )
    elif sysmon_installed:
        findings.append(
            Finding(
                id="runtime:linux:sysmon-stopped",
                category="runtime",
                severity=Severity.MEDIUM,
                title="Sysmon for Linux is installed but not running",
                detail="The sysmon binary is present but the sysmon systemd service is not active.",
                remediation="Inspect the sysmon unit status with: systemctl status sysmon && journalctl -u sysmon -n 50",
                source="which/systemctl",
            )
        )

    meta["sysmon"] = {
        "installed": sysmon_installed,
        "running": sysmon_running,
        "alerts_24h": sysmon_alerts_24h,
    }

    # Inspect live /proc/*/exe paths for processes executing from /tmp, /dev/shm, deleted binaries, or unmanaged origins
    proc_root = Path("/proc")
    if proc_root.is_dir():
        proc_count = 0
        seen_paths: set[str] = set()
        origin_cache: dict[str, str] = {}
        third_party_procs: list[dict] = []
        unmanaged_procs = 0
        std_linux_prefixes = ("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/snap/")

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
            bin_name = Path(clean_target).name
            susp, susp_reason = is_suspicious_exec_path(clean_target)
            if susp:
                findings.append(
                    Finding(
                        id=f"runtime:linux:proc-tmp:{_safe_id(bin_name)}",
                        category="runtime",
                        severity=Severity.HIGH,
                        title=f"Process running from transient directory ({susp_reason}): {bin_name}",
                        detail=f"PID {entry.name} -> {target}",
                        remediation="Investigate and terminate processes executing from world-writable temp or shared-memory directories.",
                        source="/proc/exe",
                    )
                )
            elif target.endswith(" (deleted)") and clean_target.startswith("/home/"):
                findings.append(
                    Finding(
                        id=f"runtime:linux:proc-deleted:{_safe_id(bin_name)}",
                        category="runtime",
                        severity=Severity.MEDIUM,
                        title=f"Process executing deleted binary under /home: {bin_name}",
                        detail=f"PID {entry.name} -> {target}",
                        remediation="Restart legitimate updated services or investigate why a running user binary was unlinked from disk.",
                        source="/proc/exe",
                    )
                )

            if not clean_target.startswith(std_linux_prefixes) and len(third_party_procs) < 40:
                origin = verify_linux_binary_origin(clean_target, origin_cache)
                if origin == "Unmanaged" and not susp and _is_allowlisted_proc(bin_name, clean_target, allowlist):
                    origin = "Allowlisted"
                third_party_procs.append(
                    {"pid": int(entry.name), "name": bin_name, "path": target, "signature": origin}
                )
                if origin == "World-Writable":
                    unmanaged_procs += 1
                    findings.append(
                        Finding(
                            id=f"runtime:linux:proc-world-writable:{_safe_id(bin_name)}",
                            category="runtime",
                            severity=Severity.CRITICAL,
                            title=f"Running process '{bin_name}' executes a world-writable binary",
                            detail=f"PID {entry.name} -> {clean_target}",
                            remediation=f"Remove world-writable permission immediately (sudo chmod o-w {clean_target}) and inspect for tampering.",
                            source="/proc/exe",
                        )
                    )
                elif origin == "Unmanaged":
                    unmanaged_procs += 1
                    if clean_target.startswith(("/home/", "/root/", "/var/")):
                        findings.append(
                            Finding(
                                id=f"runtime:linux:proc-unmanaged:{_safe_id(bin_name)}",
                                category="runtime",
                                severity=Severity.LOW,
                                title=f"Unmanaged binary running outside system paths: {bin_name}",
                                detail=f"PID {entry.name} -> {clean_target}",
                                remediation=f"Confirm '{bin_name}' ({clean_target}) is intentional; add '{bin_name}' to runtime.unsigned_allowlist in config.json to silence.",
                                source="/proc/exe",
                            )
                        )
        if proc_count:
            meta["total_processes"] = proc_count
            tools.append("/proc")
        if third_party_procs:
            third_party_procs.sort(key=lambda p: (p["signature"] in {"Package-Managed", "Allowlisted"}, p["name"].lower()))
            meta["running_third_party_procs"] = third_party_procs
            meta["unsigned_procs_count"] = unmanaged_procs

    # 24h critical journal events, dmesg kernel panics/oops, and sudo auth failures
    journal_stdout = ""
    dmesg_stdout = ""
    sudo_auth_text = ""

    if which("journalctl"):
        tools.append("journalctl")
        j_crit = run_cmd(
            ["journalctl", "-p", "crit..emerg", "--since", "24 hours ago", "--no-pager", "-n", "25"],
            timeout=10,
        )
        if j_crit.returncode == 0 and j_crit.stdout:
            journal_stdout = j_crit.stdout

        j_sudo = run_cmd(
            ["journalctl", "-t", "sudo", "--since", "24 hours ago", "--no-pager"],
            timeout=10,
        )
        if j_sudo.returncode == 0 and j_sudo.stdout:
            sudo_auth_text = j_sudo.stdout

    if which("dmesg"):
        d_res = run_cmd(["dmesg"], timeout=5)
        if d_res.returncode == 0 and d_res.stdout:
            tools.append("dmesg")
            dmesg_stdout = d_res.stdout

    if not sudo_auth_text and Path("/var/log/auth.log").is_file():
        try:
            with Path("/var/log/auth.log").open("r", encoding="utf-8", errors="replace") as fh:
                sudo_auth_text = "\n".join(
                    ln.rstrip("\r\n")
                    for ln in fh
                    if "sudo" in ln.lower() or "incorrect password attempts" in ln.lower()
                )
        except OSError:
            pass

    linux_ev = _summarize_linux_journal_crit(journal_stdout, dmesg_stdout, sudo_auth_text)
    meta["critical_events_24h"] = {
        "crit_count": linux_ev["crit_count"],
        "crit_lines": linux_ev["crit_lines"],
        "kernel_panic_count": len(linux_ev["kernel_panic_lines"]),
        "sudo_failures_24h": linux_ev["sudo_failures"],
    }

    if linux_ev["crit_count"] > 0:
        findings.append(
            Finding(
                id="runtime:linux:journal-crit-24h",
                category="runtime",
                severity=Severity.MEDIUM,
                title=f"{linux_ev['crit_count']} critical/emergency journal event(s) in the last 24h",
                detail=" | ".join(linux_ev["crit_lines"][:3]),
                remediation="Inspect critical journal entries with: journalctl -p crit..emerg --since '24 hours ago'",
                source="journalctl",
            )
        )
    if linux_ev["kernel_panic_lines"]:
        findings.append(
            Finding(
                id="runtime:linux:kernel-panic",
                category="runtime",
                severity=Severity.HIGH,
                title=f"Kernel panic or oops detected in dmesg ({len(linux_ev['kernel_panic_lines'])} line(s))",
                detail=" | ".join(linux_ev["kernel_panic_lines"][:3]),
                remediation="Inspect full kernel ring buffer with: dmesg -T and verify kernel, driver, or hardware stability.",
                source="dmesg",
            )
        )
    if linux_ev["sudo_failures"] >= 5:
        findings.append(
            Finding(
                id="runtime:linux:sudo-failures-24h",
                category="runtime",
                severity=Severity.MEDIUM,
                title=f"{linux_ev['sudo_failures']} failed sudo authentication attempt(s) in the last 24h",
                detail="Repeated sudo authentication failures recorded in system logs.",
                remediation="Verify authorized administrative activity and inspect sudo logs via journalctl -t sudo.",
                source="journalctl/auth.log",
            )
        )

    return findings, " + ".join(tools) or "linux-proc", meta


def _check_windows_runtime(config: dict) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}
    allowlist = list(config.get("runtime", {}).get("unsigned_allowlist", []) or [])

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
            if sig in {"Unsigned", "Untrusted"} and not susp and _is_allowlisted_proc(pname, ppath, allowlist):
                sig = "Allowlisted"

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
                if sig not in TRUSTED_SIGNATURES:
                    unsigned_count += 1
                findings.append(
                    Finding(
                        id=f"runtime:proc:suspicious-path:{sp}",
                        category="runtime",
                        severity=Severity.CRITICAL if sig not in TRUSTED_SIGNATURES else Severity.HIGH,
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
                        remediation=f"Confirm '{pname}' ({ppath}) is a trusted tool; add '{pname}' to runtime.unsigned_allowlist in config.json to silence, or scan if unrecognized.",
                        source="WinVerifyTrust",
                    )
                )

        third_party_procs.sort(key=lambda item: (item["signature"] in TRUSTED_SIGNATURES | {"Allowlisted"}, item["name"].lower()))
        meta["running_third_party_procs"] = third_party_procs[:100]
        meta["unsigned_procs_count"] = unsigned_count

    ps_exe = which("powershell") or which("pwsh")
    if not ps_exe:
        _collect_windows_sysmon(findings, tools, meta, None)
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

    # 3. Stopped Automatic (non-delayed) Windows services that did not exit cleanly.
    # ExitCode 0 means the service ran and stopped on its own (updaters, installers such as
    # GoogleUpdater or WslInstaller do this by design): that is not a failure.
    ps_svc = (
        "Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State!='Running'\" -ErrorAction Stop | "
        "Where-Object { -not $_.DelayedAutoStart -and $_.ExitCode -ne 0 } | Select-Object -ExpandProperty Name | ConvertTo-Json -Compress"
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
                        title=f"{len(stopped)} Automatic Windows service(s) stopped with an error",
                        detail=", ".join(stopped[:10]),
                        remediation="Inspect the failing services via Get-Service, services.msc or the System event log (non-zero exit code).",
                        source="Win32_Service",
                    )
                )
        except json.JSONDecodeError:
            pass

    # 4. Critical Windows Event Log triage (last 24h across Security, System, Defender)
    ps_ev24 = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$since = (Get-Date).AddHours(-24); "
        "$lc = 0; $ac = 0; "
        "try { foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102,4720,4732;StartTime=$since} -ErrorAction Stop)) { "
        "if ($e.Id -eq 1102) { $lc++ } else { $ac++ } } } catch {} "
        "$cr = 0; $sv = @(); "
        "try { foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System';Id=104,41,1001,7045;StartTime=$since} -ErrorAction Stop)) { "
        "if ($e.Id -eq 104) { $lc++ } "
        "elseif ($e.Id -eq 41 -or $e.Id -eq 1001) { $cr++ } "
        "elseif ($e.Id -eq 7045 -and $sv.Count -lt 5) { "
        "$sn = if ($e.Properties -and $e.Properties.Count -gt 0 -and $e.Properties[0].Value) { [string]$e.Properties[0].Value } "
        "elseif ($e.Message) { ($e.Message -split '\\r?\\n')[0] } else { 'unknown' }; "
        "$sn = $sn.Trim(); if ($sn.Length -gt 80) { $sn = $sn.Substring(0, 80) }; "
        "$tm = if ($e.TimeCreated) { $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }; "
        "$sv += [PSCustomObject]@{ name=$sn; time=$tm } } } } catch {} "
        "$da = 0; "
        "try { $da = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,5001;StartTime=$since} -ErrorAction Stop).Count } catch {} "
        "[PSCustomObject]@{ LogCleared=$lc; Crashes=$cr; NewServices=@($sv); DefenderAlerts=$da; AccountChanges=$ac } | ConvertTo-Json -Compress -Depth 3"
    )
    ev24_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_ev24], timeout=12)
    if ev24_res.returncode == 0 and ev24_res.stdout.strip():
        tools.append("EventLog24h")
        win_ev = _summarize_windows_security_events(ev24_res.stdout)
    else:
        win_ev = _summarize_windows_security_events("")

    meta["critical_events_24h"] = {
        "log_cleared": win_ev["log_cleared"],
        "crashes_24h": win_ev["crashes_24h"],
        "new_services_24h": len(win_ev["new_services"]),
        "new_services": win_ev["new_services"],
        "defender_alerts_24h": win_ev["defender_alerts_24h"],
        "account_changes_24h": win_ev["account_changes_24h"],
    }

    if win_ev["log_cleared"] > 0:
        findings.append(
            Finding(
                id="runtime:win:log-cleared-24h",
                category="runtime",
                severity=Severity.HIGH,
                title=f"Security/System event log cleared in the last 24h ({win_ev['log_cleared']} event(s))",
                detail="Event ID 1102 (Security) or 104 (System) recorded in the last 24 hours.",
                remediation="Verify whether an administrator cleared logs intentionally; audit Event 1102/104 immediately.",
                source="Get-WinEvent 1102/104",
            )
        )
    if win_ev["crashes_24h"] > 0:
        findings.append(
            Finding(
                id="runtime:win:crash-24h",
                category="runtime",
                severity=Severity.MEDIUM,
                title=f"Unexpected shutdown or BSOD in the last 24h ({win_ev['crashes_24h']} event(s))",
                detail="System Event 41 (Kernel-Power) or Event 1001 (BugCheck) recorded in the last 24 hours.",
                remediation="Inspect Event Viewer -> System for Event ID 41/1001 and check minidumps or hardware stability.",
                source="Get-WinEvent 41/1001",
            )
        )
    if len(win_ev["new_services"]) > 0:
        svc_names = ", ".join(s["name"] for s in win_ev["new_services"][:5] if s.get("name"))
        findings.append(
            Finding(
                id="runtime:win:new-service-24h",
                category="runtime",
                severity=Severity.LOW,
                title=f"New Windows service(s) installed in the last 24h ({len(win_ev['new_services'])})",
                detail=f"Recently installed services (Event 7045): {svc_names}.",
                remediation="Verify each newly registered service (Event ID 7045) corresponds to expected software or updates.",
                source="Get-WinEvent 7045",
            )
        )
    if win_ev["defender_alerts_24h"] > 0:
        findings.append(
            Finding(
                id="runtime:win:defender-alert-24h",
                category="runtime",
                severity=Severity.HIGH,
                title=f"Windows Defender threat or tamper event in the last 24h ({win_ev['defender_alerts_24h']})",
                detail="Defender Operational Event ID 1116 (threat detected) or 5001 (real-time protection disabled) recorded.",
                remediation="Open Windows Security protection history immediately and inspect Defender Event IDs 1116/5001.",
                source="Get-WinEvent Defender",
            )
        )
    if win_ev["account_changes_24h"] > 0:
        findings.append(
            Finding(
                id="runtime:win:account-change-24h",
                category="runtime",
                severity=Severity.MEDIUM,
                title=f"Local user or admin group modified in the last 24h ({win_ev['account_changes_24h']} event(s))",
                detail="Security Event ID 4720 (user created) or 4732 (member added to local security group) recorded.",
                remediation="Audit Event Viewer -> Security (Event IDs 4720/4732) to confirm authorized account changes.",
                source="Get-WinEvent 4720/4732",
            )
        )

    # 5. Passive Microsoft Sysinternals Sysmon telemetry check (24h Event 1/7/10)
    _collect_windows_sysmon(findings, tools, meta, ps_exe)

    return findings, " + ".join(tools), meta


def _collect_windows_sysmon(
    findings: list[Finding],
    tools: list[str],
    meta: dict,
    ps_exe: str | None,
) -> None:
    """Detect Windows Sysmon presence/state and passively parse 24h Event 1/7/10 alerts."""
    sysmon_installed, sysmon_running, sysmon_svc = _detect_windows_sysmon()
    tools.append("Sysmon")
    if not sysmon_installed:
        meta["sysmon"] = {"installed": False, "running": False, "alerts_24h": 0}
        findings.append(
            Finding(
                id="runtime:win:sysmon-missing",
                category="runtime",
                severity=Severity.NOT_INSTALLED,
                title="Microsoft Sysinternals Sysmon is not installed",
                detail="Sysmon service (Sysmon64/Sysmon) was not found; deep process/DLL telemetry is unavailable.",
                remediation="Optional: install Microsoft Sysinternals Sysmon with a community config (e.g. SwiftOnSecurity) for deep process/DLL telemetry.",
                source="winreg/sc",
            )
        )
        return

    if not sysmon_running:
        meta["sysmon"] = {"installed": True, "running": False, "alerts_24h": 0}
        findings.append(
            Finding(
                id="runtime:win:sysmon-stopped",
                category="runtime",
                severity=Severity.MEDIUM,
                title="Sysmon is installed but not running",
                detail=f"Sysmon service ({sysmon_svc}) is registered but not in RUNNING state; 24h telemetry is unavailable.",
                remediation="Inspect the Sysmon service state and System event logs to verify why the service is stopped.",
                source="winreg/sc",
            )
        )
        return

    if not ps_exe:
        meta["sysmon"] = {"installed": True, "running": True, "alerts_24h": 0}
        findings.append(
            Finding(
                id="runtime:win:sysmon-active",
                category="runtime",
                severity=Severity.INFO,
                title="Sysmon telemetry active (0 high-fidelity alerts in 24h)",
                detail=f"Sysmon service ({sysmon_svc}) is running (PowerShell unavailable to query Operational log).",
                remediation="",
                source="Sysmon",
            )
        )
        return

    ps_sysmon = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$since = (Get-Date).AddHours(-24); "
        "$evts = @(); "
        "$denied = $false; "
        "try { "
        "$evts = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,7,10;StartTime=$since} -MaxEvents 100 -ErrorAction Stop | "
        "ForEach-Object { [PSCustomObject]@{ Id=$_.Id; Message=$_.Message; Xml=$_.ToXml() } }) "
        "} catch { if ($_.Exception -is [System.UnauthorizedAccessException]) { $denied = $true } } "
        "if ($denied) { '{\"access_denied\":true}' } "
        "elseif ($evts.Count -gt 0) { @($evts) | ConvertTo-Json -Compress -Depth 3 } "
        "else { '[]' }"
    )
    sys_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_sysmon], timeout=10)
    raw_sys = sys_res.stdout.strip() if sys_res.returncode == 0 else ""
    if raw_sys == '{"access_denied":true}':
        meta["sysmon"] = {"installed": True, "running": True, "alerts_24h": 0, "log_readable": False}
        findings.append(
            Finding(
                id="runtime:win:sysmon-unprivileged",
                category="runtime",
                severity=Severity.INFO,
                title="Sysmon service is running (Operational log unreadable without Administrator rights)",
                detail=f"Sysmon service ({sysmon_svc}) is active, but Microsoft-Windows-Sysmon/Operational requires elevated privileges to read.",
                remediation="Run the scheduled task as SYSTEM/Administrator to audit Sysmon 24h events.",
                source="Get-WinEvent Sysmon",
            )
        )
        return

    sysmon_ev = _parse_sysmon_events(raw_sys)
    meta["sysmon"] = {
        "installed": True,
        "running": True,
        "alerts_24h": sysmon_ev["alerts_24h"],
        "lsass_access": sysmon_ev["lsass_access"],
        "temp_exec": sysmon_ev["temp_exec"],
        "unsigned_dll": sysmon_ev["unsigned_dll"],
    }
    if sysmon_ev["lsass_access"] > 0:
        findings.append(
            Finding(
                id="runtime:win:sysmon-lsass-access",
                category="runtime",
                severity=Severity.HIGH,
                title=f"Sysmon recorded {sysmon_ev['lsass_access']} process access event(s) targeting lsass.exe (24h)",
                detail="; ".join(sysmon_ev["lsass_access_items"]),
                remediation="Investigate the source process(es) accessing lsass.exe for potential credential dumping activity.",
                source="Sysmon Event 10",
            )
        )
    if sysmon_ev["temp_exec"] > 0:
        findings.append(
            Finding(
                id="runtime:win:sysmon-temp-exec",
                category="runtime",
                severity=Severity.LOW,
                title=f"Sysmon recorded {sysmon_ev['temp_exec']} process execution(s) from Temp directory (24h)",
                detail="; ".join(sysmon_ev["temp_exec_items"]),
                remediation="Confirm processes launched from Temp folders belong to legitimate installers or updaters.",
                source="Sysmon Event 1",
            )
        )
    if sysmon_ev["unsigned_dll"] > 0:
        findings.append(
            Finding(
                id="runtime:win:sysmon-unsigned-dll",
                category="runtime",
                severity=Severity.LOW,
                title=f"Sysmon recorded {sysmon_ev['unsigned_dll']} unsigned DLL load(s) (24h)",
                detail="; ".join(sysmon_ev["unsigned_dll_items"]),
                remediation="Verify unsigned DLL loads belong to trusted local applications.",
                source="Sysmon Event 7",
            )
        )
    if sysmon_ev["alerts_24h"] == 0:
        findings.append(
            Finding(
                id="runtime:win:sysmon-active",
                category="runtime",
                severity=Severity.INFO,
                title="Sysmon telemetry active (0 high-fidelity alerts in 24h)",
                detail=f"Sysmon service ({sysmon_svc}) is running and Microsoft-Windows-Sysmon/Operational yielded 0 alerts in 24h.",
                remediation="",
                source="Sysmon",
            )
        )


def _check_macos_runtime(config: dict) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    tools: list[str] = []
    meta: dict = {}
    allowlist = list(config.get("runtime", {}).get("unsigned_allowlist", []) or [])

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

    # Enumerate non-Apple processes via ps & check codesign signatures
    ps_res = run_cmd(["ps", "-axo", "pid=,comm="], timeout=8)
    if ps_res.returncode == 0 and ps_res.stdout:
        tools.append("ps + codesign")
        total_procs = 0
        seen_paths: set[str] = set()
        third_party_procs: list[dict] = []
        sig_cache: dict[str, str] = {}
        unsigned_mac = 0
        std_mac_prefixes = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/")

        for line in ps_res.stdout.splitlines():
            st = line.strip()
            if not st:
                continue
            parts = st.split(None, 1)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            total_procs += 1
            pid = int(parts[0])
            comm = parts[1].strip()
            if not comm.startswith("/") or comm.startswith(std_mac_prefixes):
                continue
            if comm in seen_paths or len(third_party_procs) >= 30:
                continue
            seen_paths.add(comm)
            pname = Path(comm).name
            sig = verify_file_signature(comm, sig_cache)
            susp, susp_reason = is_suspicious_exec_path(comm)
            if sig in {"Unsigned", "Untrusted"} and not susp and _is_allowlisted_proc(pname, comm, allowlist):
                sig = "Allowlisted"
            third_party_procs.append({"pid": pid, "name": pname, "path": comm, "signature": sig})
            sp = _safe_id(pname)
            if sig == "Tampered":
                unsigned_mac += 1
                findings.append(
                    Finding(
                        id=f"runtime:macos:proc-tampered:{sp}",
                        category="runtime",
                        severity=Severity.CRITICAL,
                        title=f"Running process '{pname}' has an INVALID/TAMPERED code signature",
                        detail=f"PID {pid} -> {comm}",
                        remediation=f"Terminate '{pname}' immediately and inspect '{comm}'.",
                        source="codesign",
                    )
                )
            elif susp:
                if sig != "Signed":
                    unsigned_mac += 1
                findings.append(
                    Finding(
                        id=f"runtime:macos:proc-suspicious-path:{sp}",
                        category="runtime",
                        severity=Severity.HIGH,
                        title=f"Running process '{pname}' executes from {susp_reason}",
                        detail=f"PID {pid} -> {comm} (Signature: {sig})",
                        remediation=f"Investigate and terminate '{pname}' if unauthorized ({comm}).",
                        source="ps",
                    )
                )
            elif sig in {"Unsigned", "Untrusted"}:
                unsigned_mac += 1
                findings.append(
                    Finding(
                        id=f"runtime:macos:proc-unsigned:{sp}",
                        category="runtime",
                        severity=Severity.LOW,
                        title=f"Unsigned non-OS process running: {pname}",
                        detail=f"PID {pid} -> {comm} (Signature: {sig})",
                        remediation=f"Confirm '{pname}' ({comm}) is expected; add '{pname}' to runtime.unsigned_allowlist in config.json to silence.",
                        source="codesign",
                    )
                )

        meta["total_processes"] = total_procs
        if third_party_procs:
            third_party_procs.sort(key=lambda item: (item["signature"] in {"Signed", "Allowlisted"}, item["name"].lower()))
            meta["running_third_party_procs"] = third_party_procs
            meta["unsigned_procs_count"] = unsigned_mac

    return findings, " + ".join(tools) or "macos-proc", meta


def run_check(config: dict) -> CheckResult:
    """Check service health, endpoint protection / IDS, and authentication failure spikes."""
    if os.name == "nt":
        findings, tool_used, meta = _check_windows_runtime(config)
    elif sys.platform == "darwin":
        findings, tool_used, meta = _check_macos_runtime(config)
    else:
        findings, tool_used, meta = _check_linux_runtime(config)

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
