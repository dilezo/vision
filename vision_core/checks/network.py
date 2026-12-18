"""Network exposure check: listening sockets (0.0.0.0/::) and host firewall status."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sys
import time

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import prefetch_cmds, run_cmd, which

try:
    from vision_core.win_trust import is_suspicious_exec_path
except ImportError:
    def is_suspicious_exec_path(path_str: str) -> tuple[bool, str]:
        """Fallback suspicious path detector when win_trust is unavailable."""
        if not path_str:
            return False, ""
        low_win = path_str.replace("/", "\\").lower()
        for marker in (
            "\\appdata\\local\\temp\\",
            "\\windows\\temp\\",
            "\\temp\\",
            "\\downloads\\",
            "\\users\\public\\",
            "\\$recycle.bin\\",
            "\\perflogs\\",
        ):
            if marker in low_win:
                return True, marker.strip("\\")
        low_posix = path_str.lower()
        for marker in ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/users/shared/"):
            if marker in low_posix:
                return True, marker.strip("/")
        return False, ""


def _split_host_port(endpoint: str) -> tuple[str, int] | None:
    endpoint = endpoint.strip()
    if not endpoint or endpoint == "*:*":
        return None
    if endpoint.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d+)$", endpoint)
        if match:
            return match.group(1), int(match.group(2))
        return None
    if ":" in endpoint:
        host, port_str = endpoint.rsplit(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return None


def _is_exposed_addr(addr: str) -> bool:
    clean = addr.split("%")[0].strip().strip("[]").lower()
    if clean in {"127.0.0.1", "::1", "localhost"} or clean.startswith("127."):
        return False
    return clean in {"0.0.0.0", "::", "*", ":::"} or not clean.startswith("127.")


_VIRTUAL_IF_RE = re.compile(
    r"(vethernet|wsl|hyper-v|vmware|vmnet|virtualbox|vboxnet|docker|npcap|loopback|tailscale|zerotier)",
    re.IGNORECASE,
)


def _parse_windows_ipconfig_virtual_ips(output: str) -> set[str]:
    """Extract IPv4/IPv6 addresses belonging to virtual switch / hypervisor adapters from ipconfig."""
    virtual_ips: set[str] = set()
    in_virtual = False
    for line in output.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace() and line.strip().endswith(":"):
            in_virtual = bool(_VIRTUAL_IF_RE.search(line))
            continue
        if not in_virtual or ":" not in line:
            continue
        key_part, val_part = line.split(":", 1)
        key_low = key_part.lower()
        if any(skip in key_low for skip in ("mask", "masque", "gateway", "passerelle", "dns", "dhcp", "wins", "subnet")):
            continue
        if "ip" not in key_low and "adresse" not in key_low:
            continue
        val = val_part.strip()
        m_v4 = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", val)
        if m_v4:
            virtual_ips.add(m_v4.group(1))
            continue
        val_clean = val.split("%")[0].strip().lower()
        if ":" in val_clean:
            try:
                virtual_ips.add(str(ipaddress.ip_address(val_clean)))
            except ValueError:
                pass
    return virtual_ips


def _detect_virtual_switch_ips() -> set[str]:
    """Detect local IP addresses bound to virtual switches (WSL2, Hyper-V, VMware, Docker)."""
    if os.name == "nt":
        res = run_cmd(["ipconfig"], timeout=6)
        if res.returncode == 0 and res.stdout:
            return _parse_windows_ipconfig_virtual_ips(res.stdout)
        return set()

    if sys.platform.startswith("linux") and which("ip"):
        res = run_cmd(["ip", "-o", "addr", "show"], timeout=6)
        if res.returncode == 0 and res.stdout:
            vips: set[str] = set()
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    iface = parts[1]
                    if re.match(r"^(docker\d+|br-[0-9a-f]+|virbr\d+|veth|cni\d+|flannel|cali|vmnet)", iface, re.IGNORECASE):
                        ip_cidr = parts[3].split("/", 1)[0].split("%", 1)[0]
                        if ip_cidr:
                            vips.add(ip_cidr.lower())
            return vips
    return set()


def _classify_bind_scope(addr: str, virtual_ips: set[str]) -> str:
    """Classify a socket bind address as loopback, wildcard, link-local, virtual-switch, or interface."""
    clean = addr.split("%")[0].strip().strip("[]").lower()
    if clean in {"127.0.0.1", "::1", "localhost"} or clean.startswith("127."):
        return "loopback"
    if clean in {"0.0.0.0", "::", "*", ":::"}:
        return "wildcard"
    if clean.startswith("fe80:") or clean.startswith("169.254."):
        return "link-local"
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_loopback:
            return "loopback"
        if ip_obj.is_link_local:
            return "link-local"
        if str(ip_obj).lower() in virtual_ips or clean in virtual_ips:
            return "virtual-switch"
    except ValueError:
        if clean in virtual_ips:
            return "virtual-switch"
    return "interface"


def _scan_linux_sockets() -> tuple[list[dict], str, bool]:
    listeners: list[dict] = []
    if which("ss"):
        res = run_cmd(["ss", "-H", "-tulpn"], timeout=15)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0].lower()
                state = parts[1]
                if proto.startswith("tcp") and state != "LISTEN":
                    continue
                parsed = _split_host_port(parts[4])
                if not parsed:
                    continue
                addr, port = parsed
                proc = " ".join(parts[6:]) if len(parts) > 6 else ""
                listeners.append({"proto": proto, "addr": addr, "port": port, "proc": proc})
            return listeners, "ss -tulpn", True

    if which("netstat"):
        res = run_cmd(["netstat", "-tulpn"], timeout=15)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4 or parts[0].lower() not in {"tcp", "tcp6", "udp", "udp6"}:
                    continue
                if parts[0].lower().startswith("tcp") and "LISTEN" not in line:
                    continue
                parsed = _split_host_port(parts[3])
                if not parsed:
                    continue
                addr, port = parsed
                proc = parts[-1] if len(parts) >= 6 else ""
                listeners.append({"proto": parts[0].lower(), "addr": addr, "port": port, "proc": proc})
            return listeners, "netstat -tulpn", True

    return listeners, "none", False


_PID_MAP_CACHE: tuple[float, dict[str, str]] | None = None


def _windows_pid_map() -> dict[str, str]:
    """PID -> image name via the in-process Toolhelp32 snapshot (tasklist took ~2.5s per call).

    Cached for a few seconds: the network module asks twice within one scan.
    """
    global _PID_MAP_CACHE
    now = time.monotonic()
    if _PID_MAP_CACHE is not None and now - _PID_MAP_CACHE[0] < 10:
        return dict(_PID_MAP_CACHE[1])
    mapping: dict[str, str] = {}
    try:
        from vision_core.win_trust import enumerate_windows_processes

        for proc in enumerate_windows_processes():
            name = str(proc.get("name") or "").strip()
            if name:
                mapping[str(proc.get("pid"))] = name
    except Exception:
        mapping = {}
    if not mapping:
        res = run_cmd(["tasklist", "/FO", "CSV", "/NH"], timeout=10)
        if res.returncode == 0 and res.stdout.strip():
            for row in csv.reader(io.StringIO(res.stdout)):
                if len(row) >= 2 and row[1].strip().isdigit():
                    mapping[row[1].strip()] = row[0].strip()
    _PID_MAP_CACHE = (now, mapping)
    return dict(mapping)


def _scan_windows_sockets() -> tuple[list[dict], str, bool]:
    listeners: list[dict] = []
    res = run_cmd(["netstat", "-ano"], timeout=15)
    if res.returncode != 0:
        return listeners, "netstat -ano", False

    pid_names = _windows_pid_map()
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto == "TCP" and len(parts) >= 5:
            state_txt = " ".join(parts[3:-1]).upper()
            is_listen = (
                "LISTEN" in state_txt
                or "ATTENTE" in state_txt
                or "ECOUTE" in state_txt
                or "ABH" in state_txt
                or parts[2] in {"0.0.0.0:0", "[::]:0", "*:*"}
            )
            if is_listen and parts[-1].isdigit():
                parsed = _split_host_port(parts[1])
                if parsed:
                    pid = parts[-1]
                    exe = pid_names.get(pid)
                    proc = f"{exe} (pid:{pid})" if exe else f"pid:{pid}"
                    listeners.append({"proto": "tcp", "addr": parsed[0], "port": parsed[1], "proc": proc})
        elif proto == "UDP" and parts[-1].isdigit():
            parsed = _split_host_port(parts[1])
            if parsed:
                pid = parts[-1]
                exe = pid_names.get(pid)
                proc = f"{exe} (pid:{pid})" if exe else f"pid:{pid}"
                listeners.append({"proto": "udp", "addr": parsed[0], "port": parsed[1], "proc": proc})
    return listeners, "netstat -ano", True


def _parse_macos_lsof(output: str) -> list[dict]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` lines into listener dicts."""
    listeners: list[dict] = []
    for line in output.splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith("COMMAND"):
            continue
        m = re.search(r"\b(TCP|UDP)\s+(\S+)(?:\s+\(LISTEN\))?$", line_s, re.IGNORECASE)
        if not m:
            continue
        proto = m.group(1).lower()
        endpoint = m.group(2)
        parsed = _split_host_port(endpoint)
        if not parsed:
            continue
        parts = line_s.split()
        cmd = parts[0] if len(parts) >= 2 else "local"
        pid = parts[1] if len(parts) >= 2 and parts[1].isdigit() else "?"
        listeners.append({"proto": proto, "addr": parsed[0], "port": parsed[1], "proc": f"{cmd} (pid:{pid})"})
    return listeners


def _scan_macos_sockets() -> tuple[list[dict], str, bool]:
    if not which("lsof"):
        return [], "lsof (missing)", False
    res = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=12)
    if res.returncode not in {0, 1} or not res.stdout.strip():
        return [], "lsof", res.returncode == 0
    return _parse_macos_lsof(res.stdout), "lsof", True


_SHELL_EXES = frozenset(
    {
        "bash",
        "sh",
        "dash",
        "zsh",
        "ash",
        "ksh",
        "ruby",
        "ruby.exe",
        "perl",
        "perl.exe",
        "php",
        "php.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "nc",
        "nc.exe",
        "ncat",
        "ncat.exe",
        "netcat",
        "socat",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "certutil.exe",
        "rundll32.exe",
        "regsvr32.exe",
    }
)

_C2_PORTS: frozenset[int] = frozenset({4444, 4445, 1337, 31337, 6667, 9001})


def _safe_id(value: str) -> str:
    """Sanitize a value for use in Finding IDs (alphanumeric, dot, dash, underscore)."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip())
    return cleaned.strip("_") or "unknown"


def _normalize_shell_exe(raw_exe: str) -> str:
    """Extract lowercased executable basename from a process name or path."""
    cleaned = str(raw_exe or "").strip().strip('"').strip("'").replace("\\", "/")
    if not cleaned:
        return ""
    return os.path.basename(cleaned).lower()


def _validate_outbound_remote_ip(remote_host: str) -> str | None:
    """Return normalized remote IP if valid and neither loopback nor unspecified."""
    clean = remote_host.split("%")[0].strip().strip("[]")
    if not clean:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return None
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        ip_obj = mapped
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return None
    return str(ip_obj)


def _record_outbound_conn(
    results: list[dict],
    seen: set[tuple[str, str, int]],
    raw_exe: str,
    pid: str,
    local_ep: str,
    remote_ep: str,
    norm_paths: dict[str, str],
) -> None:
    """Validate and append a deduplicated outbound ESTABLISHED TCP connection entry."""
    if not _split_host_port(local_ep):
        return
    remote_parsed = _split_host_port(remote_ep)
    if not remote_parsed:
        return
    remote_ip = _validate_outbound_remote_ip(remote_parsed[0])
    if not remote_ip:
        return
    remote_port = int(remote_parsed[1])
    exe = _normalize_shell_exe(raw_exe) or (f"pid:{pid}" if pid and pid != "?" else "unknown")
    key = (exe.lower(), remote_ip, remote_port)
    if key in seen:
        return
    seen.add(key)
    pid_str = str(pid or "?")
    path = norm_paths.get(pid_str.lower()) or norm_paths.get(exe.lower()) or ""
    results.append(
        {
            "exe": exe,
            "pid": pid_str,
            "path": path,
            "local": local_ep,
            "remote": remote_ep,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
        }
    )


def _parse_outbound_connections(
    raw_text: str,
    platform_os: str,
    pid_map: dict[str, str] | None = None,
    exe_paths: dict[str, str] | None = None,
) -> list[dict]:
    """Parse ALL non-loopback, non-unspecified ESTABLISHED TCP connections across OSes."""
    if not raw_text:
        return []

    os_key = (platform_os or "").strip().lower()
    norm_paths = {str(k).lower(): str(v) for k, v in (exe_paths or {}).items() if v}
    results: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    if os_key == "nt":
        pids = pid_map or {}
        for line in raw_text.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP" or not parts[-1].isdigit():
                continue
            state_upper = " ".join(parts[3:-1]).upper()
            if not (state_upper in {"ESTABLISHED", "ETABLIE", "ÉTABLIE", "HERGESTELLT"} or "TABLI" in state_upper):
                continue
            pid = parts[-1]
            raw_exe = pids.get(pid) or f"pid:{pid}"
            _record_outbound_conn(results, seen, raw_exe, pid, parts[1], parts[2], norm_paths)
        return results

    if os_key.startswith("linux"):
        for line in raw_text.splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            parts = line_s.split()
            if "users:(" in line_s:
                if len(parts) >= 5 and parts[0].isdigit() and parts[1].isdigit():
                    local_ep, remote_ep = parts[2], parts[3]
                elif len(parts) >= 6 and parts[0].upper() in {"ESTAB", "ESTABLISHED"}:
                    local_ep, remote_ep = parts[3], parts[4]
                elif len(parts) >= 7 and parts[0].lower().startswith("tcp") and parts[1].upper() in {"ESTAB", "ESTABLISHED"}:
                    local_ep, remote_ep = parts[4], parts[5]
                else:
                    continue
                matches = list(re.finditer(r'\("([^"]+)",pid=(\d+)', line_s))
                if matches:
                    for m_proc in matches:
                        _record_outbound_conn(results, seen, m_proc.group(1), m_proc.group(2), local_ep, remote_ep, norm_paths)
                else:
                    _record_outbound_conn(results, seen, "unknown", "?", local_ep, remote_ep, norm_paths)
            elif len(parts) >= 7 and parts[0].lower().startswith("tcp") and parts[5].upper() in {"ESTABLISHED", "ESTAB"}:
                m_proc = re.match(r"^(\d+)/(.+)$", parts[6])
                if m_proc:
                    _record_outbound_conn(results, seen, m_proc.group(2), m_proc.group(1), parts[3], parts[4], norm_paths)
                else:
                    _record_outbound_conn(results, seen, "unknown", "?", parts[3], parts[4], norm_paths)
            elif len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit():
                _record_outbound_conn(results, seen, "unknown", "?", parts[2], parts[3], norm_paths)
            elif len(parts) >= 5 and parts[0].upper() in {"ESTAB", "ESTABLISHED"}:
                _record_outbound_conn(results, seen, "unknown", "?", parts[3], parts[4], norm_paths)
        return results

    if os_key == "darwin":
        for line in raw_text.splitlines():
            line_s = line.strip()
            if not line_s or line_s.startswith("COMMAND"):
                continue
            m = re.search(r"\bTCP\s+(\S+)->(\S+)\s+\(ESTABLISHED\)", line_s, re.IGNORECASE)
            if not m:
                continue
            parts = line_s.split()
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            _record_outbound_conn(results, seen, parts[0], parts[1], m.group(1), m.group(2), norm_paths)
        return results

    return results


def _parse_outbound_shell_connections(
    raw_text: str,
    platform_os: str,
    pid_map: dict[str, str] | None = None,
) -> list[dict]:
    """Parse ESTABLISHED non-loopback TCP connections owned by shell or LOLBin executables."""
    conns = _parse_outbound_connections(raw_text, platform_os, pid_map=pid_map)
    results: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for conn in conns:
        exe = str(conn.get("exe") or "").lower()
        if exe not in _SHELL_EXES:
            continue
        remote_ip = str(conn.get("remote_ip") or "")
        key = (exe, remote_ip)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "exe": exe,
                "pid": str(conn.get("pid") or ""),
                "local": str(conn.get("local") or ""),
                "remote": str(conn.get("remote") or ""),
                "remote_ip": remote_ip,
            }
        )
    return results


def _parse_outbound_fw_policy(raw_text: str, platform_os: str) -> str:
    """Parse default outbound firewall policy ('Block', 'Allow', or 'Unknown')."""
    if not raw_text:
        return "Unknown"
    os_key = (platform_os or "").strip().lower()
    low = raw_text.lower()

    if os_key == "nt":
        if "allowoutbound" in low:
            return "Allow"
        if "blockoutbound" in low:
            return "Block"
        return "Unknown"

    if os_key.startswith("linux"):
        for line in raw_text.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith("default:"):
                if "deny (outgoing)" in stripped or "reject (outgoing)" in stripped:
                    return "Block"
                if "allow (outgoing)" in stripped:
                    return "Allow"
        return "Unknown"

    return "Unknown"


def _evaluate_outbound_connections(
    conns: list[dict],
    outbound_whitelist: set[int],
) -> tuple[list[Finding], list[dict]]:
    """Classify active outbound connections and emit Zero-Trust egress findings."""
    findings: list[Finding] = []
    annotated: list[dict] = []
    seen_alerts: set[tuple] = set()
    alert_count = 0
    seen_nonstandard: set[tuple[str, int]] = set()
    nonstandard_entries: list[str] = []

    for conn in conns:
        entry = dict(conn)
        exe = str(entry.get("exe") or "unknown")
        exe_low = exe.lower()
        pid = str(entry.get("pid") or "?")
        path = str(entry.get("path") or "")
        local = str(entry.get("local") or "")
        remote = str(entry.get("remote") or "")
        remote_ip = str(entry.get("remote_ip") or "")
        raw_port = entry.get("remote_port")
        if raw_port is not None:
            remote_port = int(raw_port)
        else:
            parsed_rp = _split_host_port(remote)
            remote_port = int(parsed_rp[1]) if parsed_rp else 0

        if exe_low in _SHELL_EXES:
            entry["status"] = "Reverse Shell"
            key = ("shell", exe_low, remote_ip)
            if key not in seen_alerts and alert_count < 10:
                seen_alerts.add(key)
                alert_count += 1
                findings.append(
                    Finding(
                        id=f"network:reverse-shell:{_safe_id(exe)}:{_safe_id(remote_ip)}",
                        category="network",
                        severity=Severity.CRITICAL,
                        title=f"[OUT] Possible reverse shell: {exe} has ESTABLISHED outbound connection to {remote}",
                        detail=f"PID: {pid} | Local: {local} -> Remote: {remote}" + (f" | Path: {path}" if path else ""),
                        remediation="Verify this process immediately; terminate the PID and inspect parent process and persistence mechanisms if unauthorized.",
                        source="outbound-sockets",
                    )
                )
        elif remote_port in _C2_PORTS:
            entry["status"] = "C2 Port"
            key = ("c2", exe_low, remote_port)
            if key not in seen_alerts and alert_count < 10:
                seen_alerts.add(key)
                alert_count += 1
                findings.append(
                    Finding(
                        id=f"network:egress:c2-port:{_safe_id(exe)}:{remote_port}",
                        category="network",
                        severity=Severity.CRITICAL,
                        title=f"[OUT] Outbound connection to known C2 port {remote_port}: {exe} -> {remote}",
                        detail=f"PID: {pid} | Local: {local} -> Remote: {remote}" + (f" | Path: {path}" if path else ""),
                        remediation="Investigate this process immediately, verify its binary signature and origin, and block the destination or terminate the PID if unauthorized.",
                        source="outbound-sockets",
                    )
                )
        else:
            susp_path, susp_marker = is_suspicious_exec_path(path) if path else (False, "")
            if susp_path:
                entry["status"] = "Temp Binary"
                key = ("temp", exe_low, remote_ip)
                if key not in seen_alerts and alert_count < 10:
                    seen_alerts.add(key)
                    alert_count += 1
                    findings.append(
                        Finding(
                            id=f"network:egress:temp-binary:{_safe_id(exe)}:{_safe_id(remote_ip)}",
                            category="network",
                            severity=Severity.HIGH,
                            title=f"[OUT] Binary in temporary/user directory has active outbound connection: {exe} -> {remote}",
                            detail=f"PID: {pid} | Path: {path} ({susp_marker}) | Local: {local} -> Remote: {remote}",
                            remediation="Inspect and verify the executable in the temporary/user directory; quarantine or terminate if unauthorized.",
                            source="outbound-sockets",
                        )
                    )
            elif remote_port in outbound_whitelist:
                entry["status"] = "Whitelisted"
            else:
                entry["status"] = "Non-Standard Port"
                ns_key = (exe_low, remote_port)
                if ns_key not in seen_nonstandard:
                    seen_nonstandard.add(ns_key)
                    nonstandard_entries.append(f"{exe} -> {remote_ip}:{remote_port}")

        annotated.append(entry)

    if nonstandard_entries:
        shown = "; ".join(nonstandard_entries[:10])
        extra = f" (+{len(nonstandard_entries) - 10} more)" if len(nonstandard_entries) > 10 else ""
        findings.append(
            Finding(
                id="network:egress:nonstandard-ports",
                category="network",
                severity=Severity.LOW,
                title=f"[OUT] {len(nonstandard_entries)} outbound connection(s) on non-whitelisted port(s)",
                detail=f"{shown}{extra}",
                remediation="Review active non-standard outbound connections and add legitimate ports to network.outbound_ports_whitelist in config.json.",
                source="outbound-sockets",
            )
        )

    return findings, annotated


def _linux_proc_exe_paths(raw_text: str) -> dict[str, str]:
    """Resolve /proc/<pid>/exe paths for PIDs present in Linux socket output."""
    paths: dict[str, str] = {}
    pids = set(re.findall(r"pid=(\d+)", raw_text))
    pids.update(re.findall(r"\b(\d+)/\S+", raw_text))
    for pid in pids:
        try:
            target = os.readlink(f"/proc/{pid}/exe")
            if target:
                paths[pid] = target.removesuffix(" (deleted)")
        except OSError:
            continue
    return paths


def _scan_outbound_connections() -> list[dict]:
    """Collect all established non-loopback TCP connections across OSes."""
    if os.name == "nt":
        res = run_cmd(["netstat", "-ano"], timeout=4)
        if res.returncode != 0 or not res.stdout:
            return []
        pid_map = _windows_pid_map()
        exe_paths = _windows_exe_paths()
        return _parse_outbound_connections(res.stdout, "nt", pid_map, exe_paths)

    if sys.platform == "darwin":
        if not which("lsof"):
            return []
        res = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout=4)
        if res.returncode not in {0, 1} or not res.stdout:
            return []
        return _parse_outbound_connections(res.stdout, "darwin")

    if which("ss"):
        res = run_cmd(["ss", "-H", "-tpn", "state", "established"], timeout=4)
        if res.returncode == 0 and res.stdout:
            return _parse_outbound_connections(res.stdout, "linux", exe_paths=_linux_proc_exe_paths(res.stdout))

    if which("netstat"):
        res = run_cmd(["netstat", "-tpn"], timeout=4)
        if res.returncode == 0 and res.stdout:
            return _parse_outbound_connections(res.stdout, "linux", exe_paths=_linux_proc_exe_paths(res.stdout))

    return []


def _scan_outbound_shell_connections() -> list[dict]:
    """Collect established non-loopback TCP connections owned by shells or LOLBins."""
    results: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for conn in _scan_outbound_connections():
        exe = str(conn.get("exe") or "").lower()
        if exe not in _SHELL_EXES:
            continue
        remote_ip = str(conn.get("remote_ip") or "")
        key = (exe, remote_ip)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "exe": exe,
                "pid": str(conn.get("pid") or ""),
                "local": str(conn.get("local") or ""),
                "remote": str(conn.get("remote") or ""),
                "remote_ip": remote_ip,
            }
        )
    return results


def _check_macos_firewall() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {"fw_active": False, "fw_known_rules": False, "fw_public_ports": [], "fw_public_apps": []}
    fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if not os.path.exists(fw_bin):
        return findings, "none", meta
    res = run_cmd([fw_bin, "--getglobalstate"], timeout=8)
    out = (res.stdout + res.stderr).strip()
    meta["macos_firewall"] = out[:120]
    meta["fw_active"] = (res.returncode == 0 and "enabled" in out.lower())
    if res.returncode == 0 and "disabled" in out.lower():
        findings.append(
            Finding(
                id="network:firewall:macos-disabled",
                category="network",
                severity=Severity.HIGH,
                title="macOS Application Firewall is disabled",
                detail=out,
                remediation="Enable the firewall in System Settings -> Network -> Firewall (or socketfilterfw --setglobalstate on).",
                source="socketfilterfw",
            )
        )
    return findings, "socketfilterfw", meta


def _check_linux_firewall(whitelist: set[int]) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {"fw_active": False, "fw_known_rules": False, "fw_public_ports": [], "fw_public_apps": []}
    if which("ufw"):
        res = run_cmd(["ufw", "status", "verbose"], timeout=10)
        out = (res.stdout + res.stderr).lower()
        if "inactive" in out:
            findings.append(
                Finding(
                    id="network:firewall:ufw-inactive",
                    category="network",
                    severity=Severity.HIGH,
                    title="UFW firewall is inactive",
                    detail="ufw status reported 'inactive'.",
                    remediation="Verify SSH rules before enabling, then run: sudo ufw enable",
                    source="ufw status",
                )
            )
            return findings, "ufw", meta
        if "active" in out:
            meta["fw_active"] = True
            meta["fw_known_rules"] = True
            meta["outbound_policy"] = _parse_outbound_fw_policy(res.stdout, "linux")
            rules = _parse_ufw_allow_rules(res.stdout)
            _collect_firewall_rule_findings(rules, whitelist, "ufw", "Close port {port} in UFW (sudo ufw delete allow {port}/{proto}) or add {port} to exposed_ports_whitelist.", findings, meta)
            return findings, "ufw", meta

    if which("firewall-cmd"):
        res = run_cmd(["firewall-cmd", "--state"], timeout=10)
        if "running" not in res.stdout.lower():
            findings.append(
                Finding(
                    id="network:firewall:firewalld-inactive",
                    category="network",
                    severity=Severity.HIGH,
                    title="firewalld is not active",
                    detail=(res.stdout or res.stderr).strip(),
                    remediation="Enable firewalld: sudo systemctl enable --now firewalld",
                    source="firewall-cmd",
                )
            )
        else:
            meta["fw_active"] = True
            meta["fw_known_rules"] = True
            p_res = run_cmd(["firewall-cmd", "--list-ports"], timeout=10)
            s_res = run_cmd(["firewall-cmd", "--list-services"], timeout=10)
            rules = _parse_firewalld_open(p_res.stdout if p_res.returncode == 0 else "", s_res.stdout if s_res.returncode == 0 else "")
            _collect_firewall_rule_findings(rules, whitelist, "firewalld", "Close port {port} in firewalld (sudo firewall-cmd --remove-port={port}/{proto} --permanent && sudo firewall-cmd --reload) or add {port} to exposed_ports_whitelist.", findings, meta)
        return findings, "firewalld", meta

    if which("nft"):
        res = run_cmd(["nft", "list", "ruleset"], timeout=10)
        if res.returncode == 0:
            if not res.stdout.strip():
                findings.append(
                    Finding(
                        id="network:firewall:nft-empty",
                        category="network",
                        severity=Severity.MEDIUM,
                        title="nftables ruleset is empty",
                        detail="nft list ruleset returned no rules.",
                        remediation="Configure ufw or nftables to filter inbound traffic.",
                        source="nftables",
                    )
                )
            else:
                meta["fw_active"] = True
            return findings, "nftables", meta

    findings.append(
        Finding(
            id="network:firewall:unknown",
            category="network",
            severity=Severity.INFO,
            title="Firewall status cannot be verified without elevation",
            detail="ufw/firewalld/nft missing or unreadable with current privileges.",
            remediation="Run with sudo or inspect ufw status / nft list ruleset.",
            source="firewall",
        )
    )
    return findings, "none", meta


_FIREWALLD_SERVICE_PORTS: dict[str, tuple[int, str]] = {
    "ssh": (22, "tcp"),
    "http": (80, "tcp"),
    "https": (443, "tcp"),
    "postgresql": (5432, "tcp"),
    "mysql": (3306, "tcp"),
    "mariadb": (3306, "tcp"),
    "redis": (6379, "tcp"),
    "mongodb": (27017, "tcp"),
    "dns": (53, "any"),
    "cockpit": (9090, "tcp"),
}


def _short_hash(items: list[str]) -> str:
    payload = "\n".join(sorted(items)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:8]


def _parse_ufw_allow_rules(output: str) -> list[dict]:
    """Parse inbound ALLOW/LIMIT rules from `ufw status` output."""
    rules: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    past_sep = False
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if set(stripped.replace(" ", "")) <= {"-"} and stripped.count("-") >= 4:
            past_sep = True
            continue
        if not past_sep:
            continue
        m = re.match(
            r"^(?P<to>.+?)\s+(?P<action>(?:ALLOW|LIMIT)(?:\s+IN|\s+OUT)?|DENY(?:\s+IN|\s+OUT)?|REJECT(?:\s+IN|\s+OUT)?|FWD)\s+(?P<src>.+?)\s*$",
            stripped,
            re.IGNORECASE,
        )
        if not m:
            continue
        action_up = " ".join(m.group("action").upper().split())
        if action_up not in {"ALLOW", "ALLOW IN", "LIMIT", "LIMIT IN"}:
            continue
        action_clean = "LIMIT" if action_up.startswith("LIMIT") else "ALLOW"
        target_clean = re.sub(r"\s*\(v6\)\s*$", "", m.group("to").strip(), flags=re.IGNORECASE)
        source_clean = re.sub(r"\s*\(v6\)\s*$", "", m.group("src").strip(), flags=re.IGNORECASE)
        key = (target_clean, action_clean, source_clean)
        if key in seen:
            continue
        seen.add(key)

        target_base = target_clean.split()[0]
        port: int | None = None
        port_start: int | None = None
        port_end: int | None = None
        proto = "any"
        pm = re.match(r"^(\d+)(?:/(tcp|udp))?$", target_base, re.IGNORECASE)
        rm = re.match(r"^(\d+):(\d+)(?:/(tcp|udp))?$", target_base, re.IGNORECASE)
        if pm:
            port = int(pm.group(1))
            proto = (pm.group(2) or "any").lower()
        elif rm:
            lo, hi = int(rm.group(1)), int(rm.group(2))
            if 1 <= lo <= hi <= 65535:
                port_start, port_end = lo, hi
            proto = (rm.group(3) or "any").lower()
        elif target_clean.lower() == "openssh":
            port = 22
            proto = "tcp"

        from_any = source_clean.lower().startswith("anywhere") or source_clean in {"0.0.0.0/0", "::/0"}
        rule_obj = {
            "target": target_clean,
            "port": port,
            "proto": proto,
            "action": action_clean,
            "source": source_clean,
            "from_any": from_any,
            "from_private": True,
        }
        if port_start is not None and port_end is not None:
            rule_obj["port_start"] = port_start
            rule_obj["port_end"] = port_end
        rules.append(rule_obj)
    return rules


def _parse_firewalld_open(ports_out: str, services_out: str) -> list[dict]:
    """Parse open ports and services from `firewall-cmd --list-ports` and `--list-services`."""
    rules: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for tok in ports_out.split():
        tok_s = tok.strip()
        if not tok_s or ("ports" in tok_s and "/" not in tok_s):
            continue
        m = re.match(r"^(\d+)(?:-(\d+))?/(tcp|udp)$", tok_s, re.IGNORECASE)
        if m:
            port = int(m.group(1)) if not m.group(2) else None
            proto = m.group(3).lower()
            if (tok_s, "ALLOW") not in seen:
                seen.add((tok_s, "ALLOW"))
                rule_obj = {"target": tok_s, "port": port, "proto": proto, "action": "ALLOW", "source": "zone", "from_any": True, "from_private": True}
                if m.group(2):
                    lo, hi = int(m.group(1)), int(m.group(2))
                    if 1 <= lo <= hi <= 65535:
                        rule_obj["port_start"] = lo
                        rule_obj["port_end"] = hi
                rules.append(rule_obj)

    for svc in services_out.split():
        svc_s = svc.strip().lower()
        if not svc_s:
            continue
        mapped = _FIREWALLD_SERVICE_PORTS.get(svc_s)
        port = mapped[0] if mapped else None
        proto = mapped[1] if mapped else "any"
        tgt = f"{svc_s} ({port}/{proto})" if port else f"service:{svc_s}"
        if (tgt, "ALLOW") not in seen:
            seen.add((tgt, "ALLOW"))
            rules.append({"target": tgt, "port": port, "proto": proto, "action": "ALLOW", "source": "zone", "from_any": True, "from_private": True})
    return rules


_OS_REQUIRED_INBOUND_PORTS: set[tuple[str, int]] = {("udp", 68), ("udp", 546)}
_WIN_BUILTIN_NONESSENTIAL_PORTS: set[int] = {67, 500, 547, 1900, 2869, 3540, 3702, 4500, 5353, 5355, 5357, 5358, 7680}
_LINUX_DISCOVERY_PORTS: set[int] = {5353, 5355, 1900}


def _get_port_decision_context(port: int, proto: str, src_name: str, is_win: bool) -> str:
    """Return concise 'Impact before blocking' context for well-known Windows/Linux ports."""
    pr_low = proto.lower()
    src_low = src_name.lower()

    if port in {3702, 5357, 5358}:
        return (
            "Impact: Windows WSD Network Discovery (auto-discovery and print/scan status events for LAN/Wi-Fi "
            "printers & scanners). Safe to block on Public Wi-Fi (-Profile Public) or completely if using USB/direct IP printers."
        )
    if port == 5353 and pr_low in {"udp", "any"}:
        return (
            "Impact: mDNS / Bonjour (.local hostnames, AirPrint/IPP network printers, Chromecast/Google Cast). "
            "Safe to block on Public Wi-Fi; blocking on Private LAN breaks Cast and mDNS printer discovery."
        )
    if port == 631:
        return (
            "Impact: IPP / CUPS printing. Needed inbound only if this host shares a printer on the LAN; "
            "outbound printing to network printers still works when inbound 631 is blocked."
        )
    if port == 9100 and pr_low in {"tcp", "any"}:
        return "Impact: RAW / JetDirect printer hardware port; never required inbound on a client workstation."
    if port in {1900, 2869}:
        return (
            "Impact: SSDP / UPnP discovery (smart TVs, media servers, routers). "
            "Safe to block unless using UPnP LAN media/device discovery."
        )
    if port == 5355 and pr_low in {"udp", "any"}:
        return (
            "Impact: Legacy Windows LLMNR fallback name resolution when DNS fails; high NTLM relay risk (Responder) "
            "and superseded by DNS/mDNS — recommended to block/disable."
        )
    if port == 3540 and pr_low in {"udp", "any"}:
        return "Impact: Legacy PNRP for Windows Remote Assistance (msra.exe); safe to block if unused."
    if port == 7680:
        return (
            "Impact: Windows Update Delivery Optimization (LAN P2P update cache); "
            "safe to block — Windows Update continues via direct HTTPS (443)."
        )
    if port in {445, 139, 137, 138}:
        return (
            "Impact: SMB / NetBIOS File & Printer Sharing. Needed inbound ONLY if other LAN devices connect TO shares "
            "or a shared printer hosted on THIS PC; outbound access to a NAS, file server, or SMB printer still works when blocked."
        )
    if port == 7000:
        if is_win or "oobe" in src_low:
            return (
                "Impact: Windows OOBE / Cross-Device Experience (OobeHostApp.exe); "
                "unnecessary for normal operation and safe to block."
            )
        return "Impact: AirPlay Receiver or local app port; safe to disable/block if unused."
    if port == 3389:
        return (
            "Impact: Remote Desktop (RDP). Needed inbound ONLY to connect INTO this PC; "
            "outbound mstsc.exe connections still work when blocked. High brute-force target — block or restrict to VPN."
        )
    if port in {5985, 5986} and pr_low in {"tcp", "any"}:
        return (
            "Impact: WinRM / PowerShell Remoting. Needed inbound ONLY for remote management INTO this host "
            "(Enter-PSSession / Ansible)."
        )
    if port == 135 and pr_low in {"tcp", "any"}:
        return (
            "Impact: Windows RPC Endpoint Mapper (remote WMI/DCOM/AD administration). "
            "Not needed inbound on standalone workstations (outbound RPC still works)."
        )
    if port in {500, 4500} and pr_low in {"udp", "any"}:
        return (
            "Impact: IPsec IKE / NAT-T VPN key exchange. Keep/whitelist only if using an IPsec/IKEv2/L2TP VPN; "
            "safe to block otherwise."
        )
    if port in {67, 547} and pr_low in {"udp", "any"}:
        return (
            "Impact: Inbound DHCPv4/DHCPv6 server port. Unnecessary on workstations unless hosting "
            "Internet Connection Sharing (ICS), Mobile Hotspot, or a local DHCP server."
        )
    return ""

_WIN_HNS_RULE_RE = re.compile(r"(hns|wsl|hyper-v|ics\s*dns|container\s*networking)", re.IGNORECASE)
_LINUX_BRIDGE_RULE_RE = re.compile(r"(virbr|docker|lxd|podman|incus|libvirt|dnsmasq)", re.IGNORECASE)
_VSWITCH_DHCP_RE = re.compile(
    r"(hns|wsl|hyper-v|vmware|virtualbox|virbr|docker|lxd|libvirt|container\s*networking)",
    re.IGNORECASE,
)
_IPSEC_RULE_RE = re.compile(r"(ipsec|ike|vpn|strongswan|tailscale|l2tp)", re.IGNORECASE)


def _match_service_required_fw_rule(src_name: str, proto: str, port: int, is_win: bool) -> dict | None:
    """Identify inbound firewall rules required by active local services (WSL2, bridges, VPNs, Linux SSH)."""
    pr_low = proto.lower()
    pr_upper = proto.upper()

    # 1. WSL2 / Hyper-V / Docker / VM Bridge DNS (53)
    if port == 53:
        if is_win and _WIN_HNS_RULE_RE.search(src_name):
            return {
                "label": "WSL2 / HNS DNS",
                "status": "Service Required (WSL2/HNS DNS)",
                "reason": (
                    "Required by WSL2 / Hyper-V / Docker virtual switch DNS. "
                    "Do NOT block 53 globally if you use WSL2 or containers, or DNS resolution inside them will break"
                ),
                "remediation": (
                    f"Do NOT block port 53 globally if you use WSL2/Docker/Hyper-V: add 53 to network.exposed_ports_whitelist "
                    f"in config.json, or restrict only the Public Wi-Fi profile: "
                    f"New-NetFirewallRule -DisplayName 'Block Public {pr_upper}/53' -Direction Inbound -Protocol {pr_upper} "
                    f"-LocalPort 53 -Profile Public -Action Block"
                ),
            }
        if not is_win and _LINUX_BRIDGE_RULE_RE.search(src_name):
            return {
                "label": "VM / Container Bridge DNS",
                "status": "Service Required (Bridge DNS)",
                "reason": (
                    "Required for local VM/container bridge DNS resolution. "
                    "Do NOT delete globally if libvirt/Docker/LXD containers rely on local DNS"
                ),
                "remediation": (
                    "Do NOT delete globally if VMs/containers use local DNS: add 53 to network.exposed_ports_whitelist "
                    "or restrict the rule to your virtual bridge interface (e.g. virbr0 / docker0)."
                ),
            }

    # 2. Virtual-switch DHCP server (67/UDP) for WSL2 / VMs / Containers
    if port == 67 and pr_low in {"udp", "any"} and _VSWITCH_DHCP_RE.search(src_name):
        return {
            "label": "VM / Container Bridge DHCP",
            "status": "Service Required (Bridge DHCP)",
            "reason": (
                "Required for DHCP IP assignment to local VMs or containers on virtual NAT/ICS switches "
                "(unnecessary if no VM/container NAT is active)"
            ),
            "remediation": (
                f"Add 67 to network.exposed_ports_whitelist if you run local VMs/WSL2/containers; "
                f"otherwise {'block on -Profile Public or ' if is_win else ''}remove this rule if virtual NAT is unused."
            ),
        }

    # 3. Active VPN tunnels
    if port == 51820 and pr_low in {"udp", "any"}:
        return {
            "label": "WireGuard VPN",
            "status": "Service Required (WireGuard)",
            "reason": "Required for incoming WireGuard VPN tunnel packets; blocking it will break WireGuard connections",
            "remediation": (
                "Add 51820 to network.exposed_ports_whitelist in config.json if you actively use WireGuard "
                "(only block/remove if the VPN is unused)."
            ),
        }
    if port == 41641 and pr_low in {"udp", "any"}:
        return {
            "label": "Tailscale Direct P2P",
            "status": "Service Required (Tailscale)",
            "reason": "Used by Tailscale for direct WireGuard P2P connections (falls back to DERP relays if blocked)",
            "remediation": (
                "Add 41641 to network.exposed_ports_whitelist in config.json if you actively use Tailscale "
                "(only block/remove if Tailscale is unused)."
            ),
        }
    if port == 1194 and (pr_low in {"udp", "any"} or "openvpn" in src_name.lower()):
        return {
            "label": "OpenVPN",
            "status": "Service Required (OpenVPN)",
            "reason": "Required for OpenVPN tunnel connectivity; blocking it will interrupt OpenVPN sessions",
            "remediation": (
                "Add 1194 to network.exposed_ports_whitelist in config.json if you actively use OpenVPN "
                "(only block/remove if OpenVPN is unused)."
            ),
        }
    if port in {500, 4500} and pr_low in {"udp", "any"} and _IPSEC_RULE_RE.search(src_name):
        return {
            "label": "IPsec / IKEv2 VPN",
            "status": "Service Required (IPsec/IKE)",
            "reason": "Required for IPsec / IKEv2 / NAT-T VPN key exchange and encapsulated traffic",
            "remediation": (
                f"Add {port} to network.exposed_ports_whitelist in config.json if you actively use an IPsec/L2TP VPN "
                "(only block/remove if unused)."
            ),
        }

    # 4. Linux remote SSH administration (22/TCP)
    if not is_win and port == 22 and pr_low in {"tcp", "any"}:
        return {
            "label": "Linux SSH Admin",
            "status": "Service Required (SSH Admin)",
            "reason": (
                "Primary remote administration channel on Linux hosts — deleting this rule over SSH "
                "will lock you out immediately"
            ),
            "remediation": (
                "Do NOT remove while connected over SSH. Add 22 to network.exposed_ports_whitelist or restrict to "
                "your admin IP (sudo ufw allow from <ADMIN_IP> to any port 22 proto tcp), and set PasswordAuthentication no."
            ),
        }

    return None


def expand_port_whitelist(entries) -> set[int]:
    """Expand port numbers and range strings ('30000:30050' / '30000-30050') into a set[int]."""
    ports: set[int] = set()
    if not isinstance(entries, (list, tuple, set)):
        return ports
    for item in entries:
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            if 1 <= item <= 65535:
                ports.add(item)
            continue
        raw = str(item).strip()
        if not raw:
            continue
        if raw.isdigit():
            val = int(raw)
            if 1 <= val <= 65535:
                ports.add(val)
            continue
        m_rng = re.match(r"^(\d+)\s*[-:]\s*(\d+)$", raw)
        if m_rng:
            lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
            if 1 <= lo <= hi <= 65535:
                ports.update(range(lo, hi + 1))
    return ports


def _is_range_whitelisted(lo: int, hi: int, whitelist: set[int]) -> bool:
    return all(p in whitelist for p in range(lo, hi + 1))


def _evaluate_firewall_rules(
    rules: list[dict],
    whitelist: set[int],
    blocked_public: set[str],
    blocked_private: set[str],
    platform_os: str = "nt",
) -> list[Finding]:
    """Normalize, annotate effective_status in-place, and emit Zero-Trust findings for inbound firewall rules."""
    findings: list[Finding] = []
    alerted: set[tuple[str, int]] = set()
    alerted_ranges: set[tuple[str, int, int]] = set()
    is_win = platform_os == "nt"
    default_scope = not is_win
    fw_source = "Get-NetFirewallPortFilter" if is_win else "firewall"

    for r in rules:
        pr = str(r.get("proto") or "any").strip().lower()
        raw_port = r.get("port")
        if raw_port is None or (isinstance(raw_port, str) and not raw_port.strip().isdigit()):
            p_start = r.get("port_start")
            p_end = r.get("port_end")
            if p_start is not None and p_end is not None:
                lo, hi = int(p_start), int(p_end)
                if _is_range_whitelisted(lo, hi, whitelist):
                    r["whitelisted"] = True
                    r["effective_status"] = "Whitelisted"
                    continue
                is_pub_open = bool(r.get("from_any", default_scope))
                is_priv_open = bool(r.get("from_private", default_scope))
                if not is_pub_open and not is_priv_open:
                    r["effective_status"] = "Blocked (overridden)"
                    continue
                scope_lbl = "Public/Any" if is_pub_open else "Private/LAN"
                r["whitelisted"] = False
                r["effective_status"] = f"Open ({scope_lbl})"
                rng_key = (pr, lo, hi)
                if rng_key not in alerted_ranges:
                    alerted_ranges.add(rng_key)
                    src_name = str(r.get("source") or r.get("target") or "rule")
                    if is_win:
                        remed = (
                            f"Disable rule '{src_name}' or block in PowerShell (Admin): "
                            f"New-NetFirewallRule -DisplayName 'Block {pr.upper()}/{lo}-{hi}' "
                            f"-Direction Inbound -Protocol {pr.upper()} -LocalPort {lo}-{hi} -Action Block "
                            f"(or add \"{lo}:{hi}\" to network.exposed_ports_whitelist in config.json)."
                        )
                    else:
                        proto_sfx = f"/{pr}" if pr != "any" else ""
                        remed = (
                            f"Remove or restrict rule: sudo ufw delete allow {lo}:{hi}{proto_sfx} "
                            f"(or add \"{lo}:{hi}\" to network.exposed_ports_whitelist in config.json)."
                        )
                    findings.append(
                        Finding(
                            id=f"network:firewall:open-range:{pr}:{lo}-{hi}",
                            category="network",
                            severity=Severity.MEDIUM,
                            title=f"[IN] Firewall allows inbound port range {lo}-{hi}/{pr.upper()} outside whitelist ({scope_lbl})",
                            detail=f"Rule: {src_name} | Range: {lo}-{hi}/{pr.upper()} ({hi - lo + 1} ports)",
                            remediation=remed,
                            source=fw_source,
                        )
                    )
                continue
            is_pub = bool(r.get("from_any", default_scope))
            is_priv = bool(r.get("from_private", default_scope))
            if not is_pub and not is_priv:
                r["effective_status"] = "Blocked (overridden)"
            else:
                scope_lbl = "Public/Any" if is_pub else "Private/LAN"
                r["effective_status"] = f"Open ({scope_lbl})"
            continue

        p = int(raw_port)
        r["whitelisted"] = p in whitelist
        src_name = str(r.get("source") or r.get("target") or "rule")

        pub_blocked = f"{pr}:{p}" in blocked_public or f"any:{p}" in blocked_public or (
            pr == "any" and f"tcp:{p}" in blocked_public and f"udp:{p}" in blocked_public
        )
        priv_blocked = f"{pr}:{p}" in blocked_private or f"any:{p}" in blocked_private or (
            pr == "any" and f"tcp:{p}" in blocked_private and f"udp:{p}" in blocked_private
        )
        is_pub_open = bool(r.get("from_any", default_scope)) and not pub_blocked
        is_priv_open = bool(r.get("from_private", default_scope)) and not priv_blocked

        if not is_pub_open and not is_priv_open:
            r["effective_status"] = "Blocked (overridden)"
            continue

        if p in whitelist:
            r["effective_status"] = "Whitelisted"
            continue

        scope_lbl = "Public/Any" if is_pub_open else "Private/LAN"
        key = (pr, p)

        if key in _OS_REQUIRED_INBOUND_PORTS:
            r["effective_status"] = "OS Required (DHCP)"
            if key not in alerted:
                alerted.add(key)
                findings.append(
                    Finding(
                        id=f"network:firewall:dhcp-client:{pr}:{p}",
                        category="network",
                        severity=Severity.LOW,
                        title=f"[IN] OS-required DHCP client inbound rule not whitelisted: {p}/{pr.upper()} ({scope_lbl})",
                        detail=(
                            f"Rule: {src_name} | Nearly mandatory for DHCP networking: stateful firewalls drop "
                            f"broadcast/multicast DHCP replies without inbound {p}/{pr.upper()}. "
                            f"(Note: DHCP server UDP/67 is NOT required on workstations.)"
                        ),
                        remediation=(
                            f"Recommended: add {p} to network.exposed_ports_whitelist in config.json to explicitly "
                            f"acknowledge this required DHCP client rule (only block if using static IPs)."
                        ),
                        source="firewall",
                    )
                )
            continue

        svc_req = _match_service_required_fw_rule(src_name, pr, p, is_win)
        if svc_req is not None:
            r["effective_status"] = svc_req["status"]
            if key not in alerted:
                alerted.add(key)
                findings.append(
                    Finding(
                        id=f"network:firewall:service-required:{pr}:{p}",
                        category="network",
                        severity=Severity.LOW,
                        title=f"[IN] Service-required inbound rule not whitelisted ({svc_req['label']}): {p}/{pr.upper()} ({scope_lbl})",
                        detail=f"Rule: {src_name} | {svc_req['reason']} | Whitelist: {sorted(whitelist)}",
                        remediation=svc_req["remediation"],
                        source=fw_source,
                    )
                )
            continue

        is_optional = (is_win and p in _WIN_BUILTIN_NONESSENTIAL_PORTS) or (
            not is_win and p in _LINUX_DISCOVERY_PORTS
        )
        decision_ctx = _get_port_decision_context(p, pr, src_name, is_win)
        ctx_suffix = f" | {decision_ctx}" if decision_ctx else ""
        if is_optional:
            r["effective_status"] = "Open (Zero-Trust Optional)"
            if key not in alerted:
                alerted.add(key)
                if is_win:
                    remed = (
                        f"Zero-Trust optional: disable '{src_name}' or run: "
                        f"New-NetFirewallRule -DisplayName 'Block {pr.upper()}/{p}' "
                        f"-Direction Inbound -Protocol {pr.upper()} -LocalPort {p} -Action Block"
                    )
                    if p == 67:
                        remed += " (DHCP server (UDP/67) is unnecessary on a workstation unless ICS/local DHCP server is used.)"
                else:
                    remed = (
                        f"Zero-Trust optional: remove rule (e.g., sudo ufw delete allow {p}/{pr}) "
                        f"if local LAN discovery is unused."
                    )
                findings.append(
                    Finding(
                        id=f"network:firewall:open-port:{pr}:{p}",
                        category="network",
                        severity=Severity.LOW,
                        title=f"[IN] Firewall allows optional non-essential port {p}/{pr.upper()} ({scope_lbl})",
                        detail=f"Rule: {src_name} | Whitelist: {sorted(whitelist)}{ctx_suffix}",
                        remediation=remed,
                        source=fw_source,
                    )
                )
            continue

        r["effective_status"] = f"Open ({scope_lbl})"
        if key not in alerted:
            alerted.add(key)
            if is_win:
                remed = (
                    f"Disable rule '{src_name}' or run in PowerShell (Admin): "
                    f"New-NetFirewallRule -DisplayName 'Block {pr.upper()}/{p}' "
                    f"-Direction Inbound -Protocol {pr.upper()} -LocalPort {p} -Action Block"
                )
            else:
                remed = (
                    f"Remove or restrict rule: sudo ufw delete allow {p}/{pr} "
                    f"(or add {p} to network.exposed_ports_whitelist)."
                )
            findings.append(
                Finding(
                    id=f"network:firewall:open-port:{pr}:{p}",
                    category="network",
                    severity=Severity.MEDIUM,
                    title=f"[IN] Firewall allows inbound port {p}/{pr.upper()} outside whitelist ({scope_lbl})",
                    detail=f"Rule: {src_name} | Whitelist: {sorted(whitelist)}{ctx_suffix}",
                    remediation=remed,
                    source=fw_source,
                )
            )

    return findings


def _collect_firewall_rule_findings(
    rules: list[dict],
    whitelist: set[int],
    fw_name: str,
    remediation_tpl: str,
    findings: list[Finding],
    meta: dict,
) -> None:
    if not rules:
        meta["firewall_open_count"] = 0
        meta["firewall_open_rules"] = []
        return

    enriched = [
        {
            **r,
            "from_any": bool(r.get("from_any", True)),
            "from_private": bool(r.get("from_private", True)),
        }
        for r in rules
    ]
    eval_findings = _evaluate_firewall_rules(
        enriched,
        whitelist,
        blocked_public=set(),
        blocked_private=set(),
        platform_os="linux",
    )
    findings.extend(eval_findings)
    hash_items = [f"{r.get('target')}:{r.get('action')}:{r.get('source')}" for r in enriched]

    meta["firewall_open_rules"] = enriched[:100]
    meta["firewall_open_count"] = len(enriched)
    meta["fw_public_ports"] = sorted(
        {
            f"{str(r.get('proto') or 'any').lower()}:{r['port']}"
            for r in enriched
            if r.get("port") is not None and r.get("from_any", True)
        }
    )
    digest = _short_hash(hash_items)
    findings.append(
        Finding(
            id=f"network:firewall:rules-baseline:{digest}",
            category="network",
            severity=Severity.INFO,
            title=f"[IN] Firewall inbound rules baseline ({len(enriched)} rule(s), hash {digest})",
            detail=", ".join(str(r.get("target")) for r in enriched[:12]),
            remediation="Any newly opened inbound firewall port will appear in the diff.",
            source=fw_name,
        )
    )


_MSIX_INLINE_NAME = re.compile(r"^@\{([^_?}]+)_[^?}]*\?ms-resource:")
_MSIX_PATH_PKG = re.compile(r"\\(?:windowsapps|systemapps)\\([^\\_]+)_", re.IGNORECASE)


def _resolve_rule_display_name(dname: str, program: str = "") -> str:
    """Turn unresolved MSIX resource names (ms-resource:...) into a readable label.

    Store/MSIX firewall rules are registered with indirect strings such as
    "ms-resource:ProductPkgDisplayName" or "@{Pkg_1.0_x64__id?ms-resource://...}" that
    Get-NetFirewallRule cannot resolve outside the owning app context.
    """
    name = (dname or "").strip()
    m = _MSIX_INLINE_NAME.match(name)
    if m:
        return m.group(1)
    if not name.lower().startswith("ms-resource:"):
        return name or "rule"
    prog = (program or "").strip()
    if prog and prog.lower() != "any":
        exe = os.path.basename(prog.replace("\\", "/"))
        pm = _MSIX_PATH_PKG.search(prog)
        return f"{exe} [{pm.group(1)}]" if pm else exe
    return name


def _expand_port_spec(spec: str) -> set[int]:
    """Expand a firewall LocalPort spec such as "53", "135,445" or "3128-3159"."""
    ports: set[int] = set()
    for part in str(spec or "").split(","):
        part = part.strip()
        if part.isdigit():
            ports.add(int(part))
        elif "-" in part:
            lo, _, hi = part.partition("-")
            if lo.strip().isdigit() and hi.strip().isdigit():
                a, b = int(lo), int(hi)
                if 0 < a <= b <= 65535 and b - a <= 4096:
                    ports.update(range(a, b + 1))
    return ports


def _windows_blocked_ports_for(blocks: list, match_tokens: set[str]) -> set[str]:
    """Return 'proto:port' keys blocked inbound on matching profiles by enabled Block rules."""
    blocked: set[str] = set()
    for b in blocks:
        if not isinstance(b, dict):
            continue
        prof = str(b.get("Profile") or "Any").lower()
        if not any(tok in prof for tok in match_tokens):
            continue
        proto = str(b.get("Protocol") or "any").lower()
        protos = ["tcp", "udp", "any"] if proto in {"any", ""} else [proto]
        for port in _expand_port_spec(str(b.get("LocalPort") or "")):
            for p in protos:
                blocked.add(f"{p}:{port}")
    return blocked


def _windows_public_blocked_ports(blocks: list) -> set[str]:
    """Return 'proto:port' keys blocked inbound on the Public profile by enabled Block rules."""
    return _windows_blocked_ports_for(blocks, {"public", "any", "all"})


def _subtract_blocked_ports(public_ports: set[str], blocked: set[str]) -> set[str]:
    """Remove Public-allowed ports that an inbound Block rule overrides."""
    result: set[str] = set()
    for key in public_ports:
        if key in blocked:
            continue
        proto, _, port = key.partition(":")
        if proto == "any":
            # An "any" Allow stays open for the protocols no Block rule covers.
            for p in ("tcp", "udp"):
                if f"{p}:{port}" not in blocked:
                    result.add(f"{p}:{port}")
            continue
        result.add(key)
    return result


_CHECK_WINDOWS_FIREWALL_PF_CMD = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop); "
    "$pm = @{}; Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | ForEach-Object { $pm[$_.InstanceID] = $_ }; "
    "$am = @{}; Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | ForEach-Object { $am[$_.InstanceID] = $_ }; "
    "$out = foreach ($r in $rules) { "
    "$p = $pm[$r.InstanceID]; $a = $am[$r.InstanceID]; "
    "$lp = if ($p) { [string]$p.LocalPort } else { '' }; "
    "$pr = if ($p) { [string]$p.Protocol } else { '' }; "
    "$app = if ($a) { [string]$a.Program } else { '' }; "
    "if ($lp -match '^\\d+$' -or ($app -and $app -ne 'Any')) { "
    "[PSCustomObject]@{ DisplayName=$r.DisplayName; Profile=[string]$r.Profile; Protocol=$pr; LocalPort=$lp; Program=$app } "
    "} }; "
    # Enabled inbound Block rules: in Windows Firewall, Block always wins over Allow.
    "$blk = foreach ($b in @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue)) { "
    "$p = $pm[$b.InstanceID]; "
    "if ($p -and [string]$p.LocalPort -match '^[\\d,\\- ]+$') { "
    "[PSCustomObject]@{ Profile=[string]$b.Profile; Protocol=[string]$p.Protocol; LocalPort=[string]$p.LocalPort } "
    "} }; "
    "[PSCustomObject]@{ Count=$rules.Count; Rules=@($out); Blocks=@($blk) } | ConvertTo-Json -Compress -Depth 3"
)


def _check_windows_firewall(whitelist: set[int]) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {"fw_active": False, "fw_known_rules": False, "fw_public_ports": [], "fw_public_apps": []}
    res = run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=10)
    if res.returncode != 0:
        return findings, "netsh", meta
    disabled_profiles: list[str] = []
    current_profile = "Unknown"
    for line in res.stdout.splitlines():
        stripped = line.strip()
        if "Profile Settings" in stripped or "Paramètres du profil" in stripped or stripped.endswith("Settings:") or stripped.endswith(":"):
            current_profile = stripped.rstrip(":")
        if re.search(r"\b(OFF|DESACTIVE|INACTIF)\b", stripped, re.IGNORECASE):
            disabled_profiles.append(current_profile)
    meta["fw_active"] = (len(disabled_profiles) == 0)
    if disabled_profiles:
        findings.append(
            Finding(
                id="network:firewall:windows-off",
                category="network",
                severity=Severity.HIGH,
                title=f"Windows Firewall disabled ({len(disabled_profiles)} profile(s))",
                detail=", ".join(disabled_profiles),
                remediation="Re-enable Windows Defender Firewall on all profiles.",
                source="netsh advfirewall",
            )
        )

    ps_exe = which("powershell") or which("pwsh")
    if ps_exe:
        pf_cmd = _CHECK_WINDOWS_FIREWALL_PF_CMD
        pf_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", pf_cmd], timeout=15)
        if pf_res.returncode == 0 and pf_res.stdout.strip():
            try:
                payload = json.loads(pf_res.stdout.strip())
                if isinstance(payload, dict):
                    meta["fw_known_rules"] = True
                    allow_count = int(payload.get("Count") or 0)
                    meta["windows_inbound_allow_rules"] = allow_count
                    if allow_count > 150:
                        findings.append(
                            Finding(
                                id="network:firewall:windows-allow-rules-high",
                                category="network",
                                severity=Severity.INFO,
                                title=f"[IN] {allow_count} enabled inbound Allow rules in Windows Firewall",
                                detail="Large number of inbound Allow rules detected.",
                                remediation="Review enabled inbound rules via Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True.",
                                source="Get-NetFirewallRule",
                            )
                        )

                    raw_rules = payload.get("Rules") or []
                    items = raw_rules if isinstance(raw_rules, list) else [raw_rules]
                    rules: list[dict] = []
                    seen_rules: set[tuple[int, str, str]] = set()
                    public_ports: set[str] = set()
                    public_apps: set[str] = set()
                    private_ports: set[str] = set()
                    private_apps: set[str] = set()
                    os_core_bins = {"system", "svchost.exe", "services.exe", "lsass.exe", "dashost.exe", "spoolsv.exe", "wininit.exe"}

                    for it in items:
                        if not isinstance(it, dict):
                            continue
                        prof = str(it.get("Profile") or "Any")
                        prof_low = prof.lower()
                        is_public = ("public" in prof_low) or ("any" in prof_low) or ("all" in prof_low)
                        is_private = ("private" in prof_low) or ("domain" in prof_low) or ("any" in prof_low) or ("all" in prof_low)
                        lp = str(it.get("LocalPort") or "").strip()
                        proto = str(it.get("Protocol") or "any").lower()
                        prog = str(it.get("Program") or "").strip()
                        dname = _resolve_rule_display_name(str(it.get("DisplayName") or "rule"), prog)

                        if not lp.isdigit():
                            m_rng = re.match(r"^(\d+)-(\d+)$", lp)
                            if m_rng:
                                lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
                                if 1 <= lo <= hi <= 65535:
                                    rules.append({
                                        "target": f"{lo}-{hi}/{proto}",
                                        "port": None,
                                        "port_start": lo,
                                        "port_end": hi,
                                        "proto": proto,
                                        "action": "ALLOW",
                                        "source": dname[:60],
                                        "from_any": is_public,
                                        "from_private": is_private,
                                        "whitelisted": _is_range_whitelisted(lo, hi, whitelist),
                                    })
                                    continue
                            if prog and prog.lower() != "any":
                                exe_base = os.path.basename(prog.replace("\\", "/")).lower()
                                if exe_base and exe_base not in os_core_bins:
                                    if is_public:
                                        public_apps.add(exe_base)
                                    if is_private:
                                        private_apps.add(exe_base)
                            continue

                        port = int(lp)
                        if is_public:
                            public_ports.add(f"{proto}:{port}")
                        if is_private:
                            private_ports.add(f"{proto}:{port}")
                        key = (port, proto, dname)
                        if key in seen_rules:
                            continue
                        seen_rules.add(key)
                        rules.append({
                            "target": f"{port}/{proto}",
                            "port": port,
                            "proto": proto,
                            "action": "ALLOW",
                            "source": dname[:60],
                            "from_any": is_public,
                            "from_private": is_private,
                            "whitelisted": port in whitelist,
                        })

                    raw_blocks_list = payload.get("Blocks") or []
                    if not isinstance(raw_blocks_list, list):
                        raw_blocks_list = [raw_blocks_list]
                    blocked_public = _windows_public_blocked_ports(raw_blocks_list)
                    blocked_private = _windows_blocked_ports_for(raw_blocks_list, {"private", "domain", "any", "all"})
                    meta["fw_public_blocked_ports"] = sorted(blocked_public)
                    meta["fw_public_ports"] = sorted(_subtract_blocked_ports(public_ports, blocked_public))
                    meta["fw_public_apps"] = sorted(public_apps)
                    meta["fw_private_blocked_ports"] = sorted(blocked_private)
                    meta["fw_private_ports"] = sorted(_subtract_blocked_ports(private_ports, blocked_private))
                    meta["fw_private_apps"] = sorted(private_apps)

                    if rules:
                        rules.sort(key=lambda r: (int(r["port"]), str(r["proto"]), str(r["source"])))
                        eval_findings = _evaluate_firewall_rules(
                            rules,
                            whitelist,
                            blocked_public=blocked_public,
                            blocked_private=blocked_private,
                            platform_os="nt",
                        )
                        meta["firewall_open_rules"] = rules[:100]
                        meta["firewall_open_count"] = len(rules)
                        digest = _short_hash([f"{r['target']}:{r['source']}" for r in rules])
                        findings.append(
                            Finding(
                                id=f"network:firewall:rules-baseline:{digest}",
                                category="network",
                                severity=Severity.INFO,
                                title=f"[IN] Windows Firewall explicit inbound ports baseline ({len(rules)} rule(s), hash {digest})",
                                detail=", ".join(sorted({str(r["target"]) for r in rules})[:15]),
                                remediation="Any newly opened explicit inbound firewall port will appear in the diff.",
                                source="Get-NetFirewallPortFilter",
                            )
                        )
                        findings.extend(eval_findings)
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

    pol_res = run_cmd(["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"], timeout=4)
    meta["outbound_policy"] = (
        _parse_outbound_fw_policy(pol_res.stdout, "nt")
        if pol_res.returncode == 0 and pol_res.stdout
        else "Unknown"
    )

    return findings, "netsh advfirewall", meta


def _extract_exe_name(proc: str) -> str:
    """Extract lowercased binary/process basename from socket proc label."""
    if not proc:
        return ""
    m = re.search(r'\(\("([^"]+)"', proc)
    if m:
        return os.path.basename(m.group(1)).lower()
    head = proc.strip().split()[0]
    if "/" in head and not head.startswith("pid:"):
        head = head.rsplit("/", 1)[-1]
    if head.startswith("pid:"):
        return ""
    return os.path.basename(head).lower()


_WIN_DISCOVERY_ROLES: dict[tuple[str, int], str] = {
    ("udp", 1900): "SSDP / UPnP",
    ("udp", 2177): "qWave Discovery",
    ("udp", 3702): "WS-Discovery",
    ("udp", 5050): "Windows CDPSvc",
    ("udp", 5353): "mDNS Discovery",
    ("tcp", 5040): "Windows CDPSvc",
    ("tcp", 5357): "WS-Discovery HTTP",
    ("tcp", 5358): "WS-Discovery HTTPS",
}


def _is_windows_workstation() -> bool:
    """True on Windows client editions (ProductType "WinNT"), False on Windows Server or elsewhere."""
    if os.name != "nt":
        return False
    try:
        import winreg  # type: ignore[import-not-found]

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\ProductOptions") as key:
            val, _ = winreg.QueryValueEx(key, "ProductType")
        return str(val).strip().lower() == "winnt"
    except OSError:
        return False


def _evaluate_socket_exposure(item: dict, scope: str, whitelist: set[int], fw_meta: dict) -> dict:
    """Classify a non-loopback socket for Visibility and determine whether Action Required is warranted."""
    proto = str(item.get("proto") or "tcp").lower()
    proto_base = "udp" if proto.startswith("udp") else "tcp"
    port = int(item.get("port") or 0)
    proc = str(item.get("proc") or "")
    exe = _extract_exe_name(proc)

    fw_active = bool(fw_meta.get("fw_active", False))
    fw_known = bool(fw_meta.get("fw_known_rules", False))
    pub_ports = set(fw_meta.get("fw_public_ports") or [])
    pub_apps = set(fw_meta.get("fw_public_apps") or [])
    blocked_ports = set(fw_meta.get("fw_public_blocked_ports") or [])
    is_fw_blocked_explicit = f"{proto_base}:{port}" in blocked_ports or f"any:{port}" in blocked_ports
    is_fw_open = (not is_fw_blocked_explicit) and (
        f"{proto_base}:{port}" in pub_ports
        or f"any:{port}" in pub_ports
        or (bool(exe) and exe in pub_apps)
    )
    priv_ports = set(fw_meta.get("fw_private_ports") or [])
    priv_apps = set(fw_meta.get("fw_private_apps") or [])
    priv_blocked = set(fw_meta.get("fw_private_blocked_ports") or [])
    is_priv_blocked_explicit = f"{proto_base}:{port}" in priv_blocked or f"any:{port}" in priv_blocked
    is_fw_open_private = (not is_priv_blocked_explicit) and (
        f"{proto_base}:{port}" in priv_ports
        or f"any:{port}" in priv_ports
        or (bool(exe) and exe in priv_apps)
    )
    unknown_fw = fw_active and not fw_known
    shielded = fw_active and fw_known and (not is_fw_open) and (not is_fw_open_private) and ("docker" not in exe)

    if port in whitelist:
        return {"role": "Whitelisted", "policy": "Whitelisted", "alert_severity": None, "title": "", "remediation": ""}

    if (proto_base, port) in _OS_REQUIRED_INBOUND_PORTS:
        if shielded:
            return {"role": "DHCP Client", "policy": "Firewall Blocked", "alert_severity": None, "title": "", "remediation": ""}
        return {
            "role": "DHCP Client",
            "policy": "OS Required (DHCP)",
            "alert_severity": Severity.LOW,
            "title": f"[IN] DHCP client socket listening on {proto_base.upper()}/{port} (not in whitelist)",
            "remediation": (
                f"Nearly mandatory for DHCP IP lease acquisition (stateful firewalls cannot match broadcast DHCP replies). "
                f"Add {port} to network.exposed_ports_whitelist in config.json to acknowledge it."
            ),
        }

    # An OpenSSH server on a Windows workstation is almost never intended: optional installers
    # (e.g. the Win32-OpenSSH MSI) start sshd automatically, unless explicitly whitelisted.
    if os.name == "nt" and proto_base == "tcp" and exe == "sshd.exe" and _is_windows_workstation():
        public_open = is_fw_open or not fw_active
        return {
            "role": "OpenSSH Server (workstation)",
            "policy": "Firewall OPEN" if public_open else ("Unknown (Need Admin)" if unknown_fw else ("Firewall Blocked" if shielded else "Private / Domain only")),
            "alert_severity": Severity.MEDIUM if public_open else Severity.LOW,
            "title": f"[IN] OpenSSH server (sshd) listening on TCP/{port} on a Windows workstation",
            "remediation": (
                "If you do not need to log in to this PC over SSH, in PowerShell (Admin): Stop-Service sshd; "
                "Set-Service sshd -StartupType Disabled; then disable the matching 'OpenSSH SSH Server' inbound firewall rule. "
                "If you need it: set 'PasswordAuthentication no' in C:\\ProgramData\\ssh\\sshd_config and keep the rule on the Private profile only."
            ),
        }

    if scope == "link-local":
        return {"role": "Link-Local", "policy": "Local Scope", "alert_severity": None, "title": "", "remediation": ""}

    if scope == "virtual-switch":
        return {"role": "Virtual Switch (WSL/VM)", "policy": "Local Scope", "alert_severity": None, "title": "", "remediation": ""}

    if proto_base == "udp" and port >= 49152:
        return {"role": "Ephemeral UDP", "policy": "OS Ephemeral", "alert_severity": None, "title": "", "remediation": ""}

    if sys.platform.startswith("linux"):
        if proto_base == "udp" and port == 5353:
            return {"role": "mDNS Discovery", "policy": "Local Discovery", "alert_severity": None, "title": "", "remediation": ""}

    if os.name == "nt":
        rpc_exes = {"lsass.exe", "wininit.exe", "services.exe", "svchost.exe", "spoolsv.exe", "winlogon.exe", "system", "wmiprvse.exe"}
        if (proto_base == "tcp" and port == 135) or (proto_base == "tcp" and port >= 49152 and exe in rpc_exes):
            if shielded:
                return {"role": "Windows RPC", "policy": "Firewall Blocked", "alert_severity": None, "title": "", "remediation": ""}
            if fw_active and fw_known and (not is_fw_open) and is_fw_open_private:
                return {"role": "Windows RPC", "policy": "Open on LAN (Private)", "alert_severity": None, "title": "", "remediation": ""}
            if unknown_fw:
                return {"role": "Windows RPC", "policy": "Unknown (Need Admin)", "alert_severity": None, "title": "", "remediation": ""}
            return {
                "role": "Windows RPC",
                "policy": "Firewall OPEN",
                "alert_severity": Severity.HIGH,
                "title": f"[IN] Windows RPC port {proto_base.upper()}/{port} reachable (firewall off or open)",
                "remediation": (
                    "Block inbound RPC on Public networks in PowerShell (Admin): "
                    f"New-NetFirewallRule -DisplayName 'Block RPC {port}' -Direction Inbound -Protocol TCP -LocalPort {port} -Profile Public -Action Block"
                ),
            }

        if port in {137, 138, 139, 445}:
            if shielded:
                return {"role": "SMB / NetBIOS", "policy": "Firewall Blocked", "alert_severity": None, "title": "", "remediation": ""}
            if fw_active and fw_known and (not is_fw_open) and is_fw_open_private:
                return {"role": "SMB / NetBIOS", "policy": "Open on LAN (Private)", "alert_severity": None, "title": "", "remediation": ""}
            if unknown_fw:
                return {"role": "SMB / NetBIOS", "policy": "Unknown (Need Admin)", "alert_severity": None, "title": "", "remediation": ""}
            return {
                "role": "SMB / NetBIOS",
                "policy": "Firewall OPEN",
                "alert_severity": Severity.HIGH,
                "title": f"[IN] Windows SMB/NetBIOS port {proto_base.upper()}/{port} exposed in Public firewall",
                "remediation": (
                    "Disable Public SMB sharing in PowerShell (Admin): "
                    "Disable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' (or scope rules to Private profile only)."
                ),
            }

        if port == 53 and exe == "svchost.exe":
            if shielded:
                return {"role": "WSL2 / ICS DNS Proxy", "policy": "Firewall Blocked", "alert_severity": None, "title": "", "remediation": ""}
            if fw_active and fw_known and (not is_fw_open) and is_fw_open_private:
                return {"role": "WSL2 / ICS DNS Proxy", "policy": "Open on LAN (Private)", "alert_severity": None, "title": "", "remediation": ""}
            if unknown_fw:
                return {"role": "WSL2 / ICS DNS Proxy", "policy": "Unknown (Need Admin)", "alert_severity": None, "title": "", "remediation": ""}
            return {
                "role": "WSL2 / ICS DNS Proxy",
                "policy": "Firewall OPEN",
                "alert_severity": Severity.MEDIUM,
                "title": f"[IN] Windows ICS DNS proxy ({proto_base.upper()}/53) is exposed in Public firewall",
                "remediation": (
                    "Block inbound DNS on Public profile in PowerShell (Admin): "
                    f"New-NetFirewallRule -DisplayName 'Block ICS DNS {port}' -Direction Inbound -Protocol {proto_base.upper()} -LocalPort {port} -Profile Public -Action Block"
                ),
            }

        if proto_base == "udp" and port == 5355:
            return {
                "role": "LLMNR",
                "policy": "Review (Hardening)",
                "alert_severity": Severity.LOW,
                "title": "[IN] LLMNR multicast name resolution is active on UDP/5355",
                "remediation": (
                    'Disable LLMNR in PowerShell (Admin): New-Item -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" '
                    "-Force | New-ItemProperty -Name EnableMulticast -Value 0 -PropertyType DWord -Force"
                ),
            }

        disc_role = _WIN_DISCOVERY_ROLES.get((proto_base, port))
        if disc_role and (port == 5353 or exe in {"svchost.exe", "dashost.exe", "system", "mdnsresponder.exe"}):
            return {"role": disc_role, "policy": "Local Discovery", "alert_severity": None, "title": "", "remediation": ""}

        if port in {902, 903, 912, 913} or "vmware-authd" in exe:
            if not fw_active or is_fw_open:
                sev, pol = Severity.HIGH, "Firewall OPEN"
            elif is_fw_open_private:
                sev, pol = Severity.MEDIUM, "Open on LAN (Private)"
            elif unknown_fw:
                sev, pol = Severity.LOW, "Unknown (Need Admin)"
            else:
                sev, pol = Severity.LOW, "Firewall Blocked"
            return {
                "role": "VMware Auth Daemon",
                "policy": pol,
                "alert_severity": sev,
                "title": f"[IN] VMware Auth Daemon listening on {proto_base.upper()}/{port} ({item.get('addr', '')})",
                "remediation": (
                    f"Blocking inbound TCP/{port} in Windows Firewall preserves local VM usage while preventing LAN console access: "
                    f"New-NetFirewallRule -DisplayName 'Block VMware Auth {port}' -Direction Inbound -Protocol TCP -LocalPort {port} -Action Block "
                    "(only stop VMAuthdService if you do not run VMware VMs on this host)."
                ),
            }

    if sys.platform == "darwin":
        if proto_base == "udp" and port == 5353:
            return {"role": "Bonjour / mDNS", "policy": "Local Discovery", "alert_severity": None, "title": "", "remediation": ""}
        if port in {5000, 7000}:
            return {
                "role": "AirPlay Receiver",
                "policy": "Review (Desktop)" if fw_active else "Exposed",
                "alert_severity": Severity.LOW if fw_active else Severity.MEDIUM,
                "title": f"[IN] macOS AirPlay Receiver listening on {proto_base.upper()}/{port}",
                "remediation": "Disable 'AirPlay Receiver' in System Settings -> General -> AirDrop & Handoff if not needed.",
            }

    if proto_base == "udp" and port == 123 and (
        not exe or exe in {"svchost.exe", "ntpd", "chronyd", "systemd-timesyncd", "timed"}
    ):
        if shielded:
            sev_ntp: str | None = (
                None
                if (is_fw_blocked_explicit and is_priv_blocked_explicit)
                else Severity.LOW
            )
            pol_ntp = "Firewall Blocked"
        elif unknown_fw:
            sev_ntp, pol_ntp = Severity.LOW, "Unknown (Need Admin)"
        elif is_fw_open_private and not is_fw_open and fw_active:
            sev_ntp, pol_ntp = Severity.MEDIUM, "Open on LAN (Private)"
        else:
            sev_ntp, pol_ntp = Severity.MEDIUM, "Firewall OPEN" if (is_fw_open or not fw_active) else "Exposed"
        if os.name == "nt":
            remed_ntp = (
                "Do NOT stop the W32Time service (clock sync is required for TLS and Kerberos). "
                "Inbound UDP/123 is only required on NTP servers / AD Domain Controllers: on a workstation, "
                "block inbound in PowerShell (Admin): New-NetFirewallRule -DisplayName 'Block UDP/123' "
                "-Direction Inbound -Protocol UDP -LocalPort 123 -Action Block (or add 123 to network.exposed_ports_whitelist)."
            )
        else:
            remed_ntp = (
                "Do NOT stop chronyd/ntpd/systemd-timesyncd (clock sync is required for TLS/Kerberos). "
                "Inbound UDP/123 is only needed if acting as an NTP server; block inbound UDP/123 or add 123 to exposed_ports_whitelist."
            )
        return {
            "role": "NTP Time Sync",
            "policy": pol_ntp,
            "alert_severity": sev_ntp,
            "title": f"[IN] NTP time sync service listening on UDP/123 ({item.get('addr', '')})",
            "remediation": remed_ntp,
        }

    svc_label = exe or "this service"
    if port == 3389:
        remed = (
            f"Disable Remote Desktop if unneeded, or restrict {proto_base.upper()}/3389 to VPN or trusted IPs in the firewall "
            f"(blocking inbound 3389 keeps outbound mstsc.exe connections working)"
            + (" (UDP/3389 is the RDP UDP transport of TermService)." if proto_base == "udp" else ".")
        )
    elif os.name == "nt":
        remed = (
            f"Block inbound in PowerShell (Admin): New-NetFirewallRule -DisplayName 'Block {proto_base.upper()}/{port}' "
            f"-Direction Inbound -Protocol {proto_base.upper()} -LocalPort {port} -Action Block — or bind {svc_label} to 127.0.0.1 / add {port} to exposed_ports_whitelist."
        )
    elif sys.platform == "darwin":
        remed = f"Bind {svc_label} to 127.0.0.1:{port}, enable macOS Application Firewall (System Settings -> Network -> Firewall), or add {port} to exposed_ports_whitelist."
    else:
        remed = f"Bind {svc_label} to 127.0.0.1:{port}, or block inbound via UFW: sudo ufw deny {port}/{proto_base} (or add {port} to exposed_ports_whitelist)."

    if shielded:
        sev: str | None = (
            None
            if (is_fw_blocked_explicit and is_priv_blocked_explicit)
            else (Severity.LOW if (os.name == "nt" or sys.platform == "darwin") else Severity.MEDIUM)
        )
        pol = "Firewall Blocked"
    elif unknown_fw:
        sev = Severity.MEDIUM
        pol = "Unknown (Need Admin)"
    elif is_fw_open_private and not is_fw_open and fw_active:
        sev = Severity.HIGH
        pol = "Open on LAN (Private)"
    else:
        sev = Severity.HIGH
        pol = "Firewall OPEN" if (is_fw_open or not fw_active) else "Exposed"

    return {
        "role": "App / Service",
        "policy": pol,
        "alert_severity": sev,
        "title": f"[IN] Exposed port outside whitelist: {proto.upper()}/{port} ({item.get('addr', '')})",
        "remediation": remed,
    }


def _windows_exe_paths() -> dict[str, str]:
    """Map lowercased process basename -> full image path for running Windows processes."""
    try:
        from vision_core.win_trust import enumerate_windows_processes
        procs = enumerate_windows_processes()
    except Exception:
        return {}
    paths: dict[str, str] = {}
    for proc in procs:
        name = str(proc.get("name") or "").lower()
        path = str(proc.get("path") or "")
        if name and path and name not in paths:
            paths[name] = path
    return paths


_SHARED_HOST_EXES = frozenset({"svchost.exe", "system", "services.exe", "lsass.exe", "dashost.exe", "wininit.exe"})


_NON_VPN_ADAPTER_RE = re.compile(
    r"(hyper-v virtual ethernet|virtualbox host-only|vmware virtual ethernet|bluetooth|wi-fi direct|vethernet\s*\(\s*wsl\b)",
    re.IGNORECASE,
)

_VPN_PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Tailscale", re.compile(r"tailscale", re.IGNORECASE)),
    ("ZeroTier", re.compile(r"zerotier", re.IGNORECASE)),
    ("WireGuard", re.compile(r"(wireguard|\bwg\d*\b)", re.IGNORECASE)),
    ("OpenVPN", re.compile(r"(openvpn|tap-windows|wintun)", re.IGNORECASE)),
    (
        "IPsec",
        re.compile(
            r"(ikev2|l2tp|sstp|wan miniport.*(?:ikev2|l2tp|sstp)|anyconnect|fortinet|"
            r"globalprotect|ipsec|strongswan|charon|nordlynx|mullvad|protonvpn)",
            re.IGNORECASE,
        ),
    ),
)

_WIN_HEADER_SKIP_RE = re.compile(r"^(?:windows ip configuration|configuration ip de windows)\b", re.IGNORECASE)
_WIN_ADAPTER_PREFIX_RE = re.compile(
    r"^(?:Carte\s+(?:Ethernet|r[\w\ufffd]*seau\s+sans\s+fil|inconnue|Tunnel|PPP)|"
    r"(?:Ethernet|Wireless\s+LAN|Unknown|Tunnel|PPP)\s+adapter)\s+(.+)$",
    re.IGNORECASE,
)


def _classify_vpn_provider(text: str) -> str | None:
    """Classify a VPN provider name from adapter/profile/interface metadata."""
    if not text:
        return None
    for provider, pattern in _VPN_PROVIDER_PATTERNS:
        if pattern.search(text):
            return provider
    return None


def _extract_ip_addr(raw: str, *, allow_link_local: bool = False) -> str | None:
    """Extract and validate a normalized IPv4/IPv6 address, rejecting loopback/unspecified/link-local."""
    clean = re.sub(r"\([^)]*\)", "", raw).strip()
    if not clean:
        return None
    token = clean.split()[0].split("/", 1)[0].split("%", 1)[0].strip()
    if not token:
        return None
    try:
        ip_obj = ipaddress.ip_address(token)
    except ValueError:
        return None
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return None
    if not allow_link_local and ip_obj.is_link_local:
        return None
    return str(ip_obj)


def _extract_tailscale_status(extra_cli: dict | None) -> tuple[bool, list[str]]:
    """Return (is_running, tailscale_ips) from optional tailscale status JSON."""
    if not extra_cli:
        return False, []
    raw_ts = extra_cli.get("tailscale_status")
    if not raw_ts:
        return False, []
    if isinstance(raw_ts, str):
        try:
            raw_ts = json.loads(raw_ts)
        except json.JSONDecodeError:
            return False, []
    if not isinstance(raw_ts, dict):
        return False, []
    running = str(raw_ts.get("BackendState") or "").strip().lower() == "running"
    if not running:
        return False, []
    ips: list[str] = []
    self_info = raw_ts.get("Self")
    if isinstance(self_info, dict):
        for raw_ip in self_info.get("TailscaleIPs") or []:
            ip_val = _extract_ip_addr(str(raw_ip))
            if ip_val and ip_val not in ips:
                ips.append(ip_val)
    return True, ips


def _parse_windows_vpn_interfaces(raw_text: str, extra_cli: dict | None = None) -> list[dict]:
    """Parse active Windows VPN tunnels from `ipconfig /all` (EN/FR) and optional `vpn_connections`."""
    sections: list[dict] = []
    current: dict | None = None
    in_dns = False

    for line in raw_text.splitlines():
        stripped_right = line.rstrip(" \t\r\n\xa0")
        if not stripped_right.strip():
            in_dns = False
            continue
        if not line[0].isspace() and stripped_right.endswith(":"):
            in_dns = False
            header = stripped_right[:-1].strip(" \t\xa0\ufffd")
            if _WIN_HEADER_SKIP_RE.match(header):
                current = None
                continue
            m_pref = _WIN_ADAPTER_PREFIX_RE.match(header)
            iface = m_pref.group(1).strip(" \t\xa0\ufffd") if m_pref else header
            current = {
                "interface": iface,
                "header": header,
                "description": "",
                "ips": [],
                "dns": [],
                "media_disconnected": False,
                "is_ppp": header.lower().startswith(("ppp adapter", "carte ppp")),
            }
            sections.append(current)
            continue

        if current is None:
            continue

        if in_dns and not re.match(r"^\s+[^:\r\n]*\.\s*:", line):
            dns_cont = _extract_ip_addr(line.strip())
            if dns_cont:
                if dns_cont not in current["dns"]:
                    current["dns"].append(dns_cont)
                continue
            in_dns = False

        if ":" not in line:
            in_dns = False
            continue

        key_part, val_part = line.split(":", 1)
        key_low = key_part.lower()
        val_clean = val_part.strip()

        if "description" in key_low:
            current["description"] = val_clean
        elif "media state" in key_low or "statut du m" in key_low:
            val_low = val_clean.lower()
            if any(tok in val_low for tok in ("disconnected", "déconnecté", "deconnecte", "d\ufffdconnect")):
                current["media_disconnected"] = True
        elif "dns servers" in key_low or "serveurs dns" in key_low or (
            "dns" in key_low and ("server" in key_low or "serveur" in key_low)
        ):
            in_dns = True
            dns_ip = _extract_ip_addr(val_clean)
            if dns_ip and dns_ip not in current["dns"]:
                current["dns"].append(dns_ip)
        elif (
            "ipv4" in key_low
            or "ipv6" in key_low
            or "ip address" in key_low
            or "adresse ip" in key_low
        ) and not any(
            skip in key_low
            for skip in (
                "dhcp",
                "iaid",
                "duid",
                "dns",
                "gateway",
                "passerelle",
                "mask",
                "masque",
                "wins",
                "routing",
                "routage",
                "server",
                "serveur",
            )
        ):
            ip_val = _extract_ip_addr(val_clean)
            if ip_val and ip_val not in current["ips"]:
                current["ips"].append(ip_val)

    connected_profiles: list[dict] = []
    if extra_cli and isinstance(extra_cli.get("vpn_connections"), list):
        for item in extra_cli["vpn_connections"]:
            if not isinstance(item, dict):
                continue
            status = str(item.get("ConnectionStatus") or item.get("connection_status") or "").strip().lower()
            if status != "connected":
                continue
            cname = str(item.get("Name") or item.get("name") or "").strip()
            if not cname:
                continue
            ctype = str(item.get("TunnelType") or item.get("tunnel_type") or "").strip()
            c_ips = [ip for ip in (_extract_ip_addr(str(v)) for v in (item.get("ips") or [])) if ip]
            connected_profiles.append({"name": cname, "type": ctype, "ips": c_ips})

    connected_map = {p["name"].lower(): p for p in connected_profiles}
    tunnels: list[dict] = []
    seen_names: set[str] = set()

    for sec in sections:
        if sec["media_disconnected"] or not sec["ips"]:
            continue
        desc = sec["description"]
        iface = sec["interface"]
        if _NON_VPN_ADAPTER_RE.search(desc):
            continue
        if _NON_VPN_ADAPTER_RE.search(iface) and not _classify_vpn_provider(desc):
            continue
        provider = _classify_vpn_provider(f"{iface} {desc}")
        if provider is None and sec["is_ppp"] and iface.lower() in connected_map:
            prof = connected_map[iface.lower()]
            provider = _classify_vpn_provider(f"{prof['name']} {prof['type']}") or "IPsec"
        if provider is None:
            continue
        name = desc or iface
        tunnels.append(
            {
                "name": name,
                "provider": provider,
                "interface": iface,
                "ips": sec["ips"],
                "dns": sec["dns"],
            }
        )
        seen_names.add(iface.lower())
        seen_names.add(name.lower())

    for prof in connected_profiles:
        if prof["name"].lower() in seen_names:
            continue
        provider = _classify_vpn_provider(f"{prof['name']} {prof['type']}") or "IPsec"
        tunnels.append(
            {
                "name": prof["name"],
                "provider": provider,
                "interface": prof["name"],
                "ips": prof["ips"],
                "dns": [],
            }
        )
        seen_names.add(prof["name"].lower())

    return tunnels


def _classify_linux_vpn_iface(iface: str) -> str | None:
    """Classify a Linux network interface name as a VPN provider if it matches known VPN naming."""
    if re.fullmatch(r"tailscale\d*", iface, re.IGNORECASE):
        return "Tailscale"
    if re.fullmatch(r"zt[a-z0-9]+", iface, re.IGNORECASE):
        return "ZeroTier"
    if re.fullmatch(r"wg\d*", iface, re.IGNORECASE):
        return "WireGuard"
    if re.fullmatch(r"(?:tun|tap)\d+", iface, re.IGNORECASE):
        return "OpenVPN"
    if re.fullmatch(r"(?:ipsec|xfrm)\d*", iface, re.IGNORECASE):
        return "IPsec"
    return None


def _parse_linux_vpn_interfaces(raw_text: str, extra_cli: dict | None = None) -> list[dict]:
    """Parse active Linux VPN tunnels from `ip -o addr show` / `ip link show up` and optional CLI extras."""
    wg_ifaces: set[str] = set()
    if extra_cli and extra_cli.get("wg_interfaces"):
        raw_wg = extra_cli["wg_interfaces"]
        if isinstance(raw_wg, str):
            wg_ifaces = {tok.strip() for tok in raw_wg.split() if tok.strip()}
        elif isinstance(raw_wg, (list, tuple, set)):
            wg_ifaces = {str(tok).strip() for tok in raw_wg if str(tok).strip()}

    by_iface: dict[str, dict] = {}
    up_link_ifaces: set[str] = set()
    has_addr_lines = False

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) >= 4 and parts[0].rstrip(":").isdigit() and parts[2] in ("inet", "inet6"):
            has_addr_lines = True
            iface = parts[1].split("@", 1)[0].rstrip(":")
            provider = _classify_linux_vpn_iface(iface)
            if provider is None and iface in wg_ifaces:
                provider = "WireGuard"
            if provider is None:
                continue
            entry = by_iface.setdefault(
                iface,
                {"name": iface, "provider": provider, "interface": iface, "ips": [], "dns": []},
            )
            ip_val = _extract_ip_addr(parts[3])
            if ip_val and ip_val not in entry["ips"]:
                entry["ips"].append(ip_val)
            continue

        m_link = re.match(r"^\d+:\s*([^\s:@]+)(?:@[^\s:]+)?:\s*<([^>]*)>", stripped)
        if m_link:
            iface = m_link.group(1)
            flags = {f.strip().upper() for f in m_link.group(2).split(",")}
            provider = _classify_linux_vpn_iface(iface)
            if provider is None and iface in wg_ifaces:
                provider = "WireGuard"
            if provider and "UP" in flags and "NO-CARRIER" not in flags:
                up_link_ifaces.add(iface)
                by_iface.setdefault(
                    iface,
                    {"name": iface, "provider": provider, "interface": iface, "ips": [], "dns": []},
                )

    tunnels: list[dict] = []
    seen_ifaces: set[str] = set()
    for iface, entry in by_iface.items():
        if entry["ips"] or iface in wg_ifaces or (not has_addr_lines and iface in up_link_ifaces):
            tunnels.append(entry)
            seen_ifaces.add(iface)

    for wg_iface in sorted(wg_ifaces):
        if wg_iface not in seen_ifaces:
            tunnels.append(
                {
                    "name": wg_iface,
                    "provider": "WireGuard",
                    "interface": wg_iface,
                    "ips": [],
                    "dns": [],
                }
            )
            seen_ifaces.add(wg_iface)

    ts_running, ts_ips = _extract_tailscale_status(extra_cli)
    if ts_running:
        ts_entry = next((t for t in tunnels if t["provider"] == "Tailscale"), None)
        if ts_entry is not None:
            for ip_val in ts_ips:
                if ip_val not in ts_entry["ips"]:
                    ts_entry["ips"].append(ip_val)
        else:
            tunnels.append(
                {
                    "name": "Tailscale",
                    "provider": "Tailscale",
                    "interface": "tailscale0",
                    "ips": ts_ips,
                    "dns": [],
                }
            )

    return tunnels


def _normalize_scutil_connected(extra_cli: dict | None) -> list[dict]:
    """Normalize optional macOS `scutil --nc list` connected entries."""
    if not extra_cli:
        return []
    raw = extra_cli.get("scutil_connected")
    if not raw or not isinstance(raw, list):
        return []
    items: list[dict] = []
    for entry in raw:
        if isinstance(entry, dict):
            name = str(entry.get("name") or entry.get("Name") or "").strip()
            typ = str(entry.get("type") or entry.get("Type") or "").strip()
            if name:
                items.append({"name": name, "type": typ})
        elif isinstance(entry, str):
            text = entry.strip()
            if not text:
                continue
            m_sc = re.search(r'"([^"]+)"(?:\s*\[([^\]]+)\])?', text)
            if m_sc and "(connected)" in text.lower():
                items.append({"name": m_sc.group(1).strip(), "type": (m_sc.group(2) or "").strip()})
            elif "(disconnected)" not in text.lower():
                items.append({"name": text, "type": ""})
    return items


def _parse_macos_vpn_interfaces(raw_text: str, extra_cli: dict | None = None) -> list[dict]:
    """Parse active macOS VPN tunnels from `ifconfig` and optional `scutil_connected` / `tailscale_status`."""
    sections: list[dict] = []
    current: dict | None = None

    for line in raw_text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            m_hdr = re.match(r"^([A-Za-z0-9_.-]+):\s+flags=\d+<([^>]*)>", line)
            if m_hdr:
                iface = m_hdr.group(1)
                if re.fullmatch(r"(?:utun|ipsec|ppp)\d+", iface, re.IGNORECASE):
                    current = {"interface": iface, "ips": []}
                    sections.append(current)
                else:
                    current = None
            else:
                current = None
            continue

        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("inet "):
            ip_val = _extract_ip_addr(stripped.split(None, 2)[1])
            if ip_val and ip_val not in current["ips"]:
                current["ips"].append(ip_val)
        elif stripped.startswith("inet6 "):
            ip_val = _extract_ip_addr(stripped.split(None, 2)[1])
            if ip_val and ip_val not in current["ips"]:
                current["ips"].append(ip_val)

    ts_running, ts_ips = _extract_tailscale_status(extra_cli)
    ts_ip_set = set(ts_ips)
    scutil_items = _normalize_scutil_connected(extra_cli)

    tunnels: list[dict] = []
    ts_matched = False
    unclaimed_utuns: list[dict] = []

    for sec in sections:
        if not sec["ips"]:
            continue
        iface = sec["interface"]
        iface_low = iface.lower()
        if ts_ip_set and any(ip in ts_ip_set for ip in sec["ips"]):
            rec = {
                "name": "Tailscale",
                "provider": "Tailscale",
                "interface": iface,
                "ips": sec["ips"],
                "dns": [],
            }
            tunnels.append(rec)
            ts_matched = True
            continue
        if iface_low.startswith(("ipsec", "ppp")):
            rec = {
                "name": iface,
                "provider": "IPsec",
                "interface": iface,
                "ips": sec["ips"],
                "dns": [],
            }
            tunnels.append(rec)
            continue
        rec = {
            "name": iface,
            "provider": "VPN",
            "interface": iface,
            "ips": sec["ips"],
            "dns": [],
        }
        tunnels.append(rec)
        unclaimed_utuns.append(rec)

    if ts_running and not ts_matched:
        tunnels.append(
            {
                "name": "Tailscale",
                "provider": "Tailscale",
                "interface": "utun",
                "ips": ts_ips,
                "dns": [],
            }
        )

    unmatched_scutil: list[dict] = []
    for item in scutil_items:
        provider = _classify_vpn_provider(f"{item['name']} {item['type']}") or "IPsec"
        if len(unclaimed_utuns) == 1 and len(scutil_items) == 1:
            unclaimed_utuns[0]["name"] = item["name"]
            unclaimed_utuns[0]["provider"] = provider
            continue
        if provider == "IPsec":
            ipsec_tunnel = next((t for t in tunnels if t["provider"] == "IPsec" and t["name"] == t["interface"]), None)
            if ipsec_tunnel is not None:
                ipsec_tunnel["name"] = item["name"]
                continue
        unmatched_scutil.append({"name": item["name"], "provider": provider})

    for item in unmatched_scutil:
        tunnels.append(
            {
                "name": item["name"],
                "provider": item["provider"],
                "interface": item["name"],
                "ips": [],
                "dns": [],
            }
        )

    return tunnels


def _parse_vpn_interfaces(raw_text: str, platform_os: str, extra_cli: dict | None = None) -> list[dict]:
    """Parse active/connected VPN interfaces across Windows (`nt`), Linux (`linux`), and macOS (`darwin`)."""
    os_key = (platform_os or "").strip().lower()
    if os_key == "nt":
        return _parse_windows_vpn_interfaces(raw_text, extra_cli)
    if os_key.startswith("linux"):
        return _parse_linux_vpn_interfaces(raw_text, extra_cli)
    if os_key == "darwin":
        return _parse_macos_vpn_interfaces(raw_text, extra_cli)
    return []


def _collect_vpn_posture() -> tuple[list[dict], list[str]]:
    """Collect active VPN tunnels and installed VPN CLI clients without blocking or failing unprivileged."""
    vpn_clis = ["wg", "openvpn", "tailscale", "zerotier-cli", "strongswan", "swanctl"]
    clients_installed = [cli for cli in vpn_clis if which(cli)]

    if os.name == "nt":
        raw_text = ""
        res = run_cmd(["ipconfig", "/all"], timeout=6)
        if res.returncode == 0 and res.stdout:
            raw_text = res.stdout
        extra_cli: dict = {}
        if which("rasdial"):
            ras = run_cmd(["rasdial"], timeout=3)
            if ras.returncode == 0 and ras.stdout:
                lines = [ln.strip() for ln in ras.stdout.splitlines() if ln.strip()]
                if len(lines) >= 3:
                    extra_cli["vpn_connections"] = [
                        {"Name": name, "ConnectionStatus": "Connected", "TunnelType": "VPN"}
                        for name in lines[1:-1]
                    ]
        return _parse_vpn_interfaces(raw_text, "nt", extra_cli or None), clients_installed

    if sys.platform == "darwin":
        raw_text = ""
        if which("ifconfig"):
            res = run_cmd(["ifconfig"], timeout=4)
            if res.returncode == 0 and res.stdout:
                raw_text = res.stdout
        extra_cli = {}
        if which("scutil"):
            sc = run_cmd(["scutil", "--nc", "list"], timeout=3)
            if sc.returncode == 0 and sc.stdout:
                connected_lines = [
                    ln.strip() for ln in sc.stdout.splitlines() if "(connected)" in ln.lower()
                ]
                if connected_lines:
                    extra_cli["scutil_connected"] = connected_lines
        if which("tailscale"):
            ts = run_cmd(["tailscale", "status", "--json"], timeout=3)
            if ts.returncode == 0 and ts.stdout:
                try:
                    extra_cli["tailscale_status"] = json.loads(ts.stdout)
                except json.JSONDecodeError:
                    pass
        return _parse_vpn_interfaces(raw_text, "darwin", extra_cli or None), clients_installed

    raw_text = ""
    if which("ip"):
        res = run_cmd(["ip", "-o", "addr", "show"], timeout=4)
        if res.returncode == 0 and res.stdout:
            raw_text = res.stdout
    extra_cli = {}
    if which("wg"):
        wg = run_cmd(["wg", "show", "interfaces"], timeout=3)
        if wg.returncode == 0 and wg.stdout.strip():
            extra_cli["wg_interfaces"] = wg.stdout.strip().split()
    if which("tailscale"):
        ts = run_cmd(["tailscale", "status", "--json"], timeout=3)
        if ts.returncode == 0 and ts.stdout:
            try:
                extra_cli["tailscale_status"] = json.loads(ts.stdout)
            except json.JSONDecodeError:
                pass
    return _parse_vpn_interfaces(raw_text, "linux", extra_cli or None), clients_installed


def _build_port_findings(actionable: list[tuple[str, int, dict, dict]], whitelist: set[int], source: str) -> list[Finding]:
    """Emit one finding per exposed port, merging generic multi-port exposures of the same process.

    A single service listening on many (often dynamic) ports would otherwise flood the report
    with one identical finding per port, and churn the baseline diff whenever ports change.
    """
    groups: dict[tuple[str, str, str, str], list[tuple[str, int, dict, dict]]] = {}
    singles: list[tuple[str, int, dict, dict]] = []
    for entry in actionable:
        _, _, item, ev = entry
        proc = str(item.get("proc") or "")
        exe = _extract_exe_name(proc)
        pid_m = re.search(r"pid:(\d+)", proc)
        # Shared service hosts run unrelated services: never merge (or program-block) them.
        if exe and pid_m and exe not in _SHARED_HOST_EXES and ev["role"] == "App / Service":
            groups.setdefault((exe, pid_m.group(1), str(ev["alert_severity"]), str(ev["policy"])), []).append(entry)
        else:
            singles.append(entry)

    findings: list[Finding] = []
    exe_paths: dict[str, str] | None = None
    for (exe, _pid, sev, policy), entries in groups.items():
        if len(entries) == 1:
            singles.extend(entries)
            continue
        ports = [f"{proto.upper()}/{port}" for proto, port, _, _ in entries]
        proc_label = str(entries[0][2].get("proc") or exe)
        exe_label = proc_label.split(" (pid:")[0] or exe
        if os.name == "nt":
            if exe_paths is None:
                exe_paths = _windows_exe_paths()
            prog = exe_paths.get(exe)
            prog_hint = f"'{prog}'" if prog else f"'<full path of {exe_label}>' (Get-Process -Id {_pid} | Select Path, as Admin)"
            remed = (
                f"Stop or uninstall the software behind {exe_label} if unneeded. Otherwise block it per program rather than per port "
                f"(its ports may be dynamic) in PowerShell (Admin): New-NetFirewallRule -DisplayName 'Block {exe_label}' "
                f"-Direction Inbound -Program {prog_hint} -Profile Public -Action Block — or add the ports to exposed_ports_whitelist."
            )
        elif sys.platform == "darwin":
            remed = f"Bind {exe} to 127.0.0.1, block it in the macOS Application Firewall, or add the ports to exposed_ports_whitelist."
        else:
            deny = "; ".join(f"sudo ufw deny {port}/{proto}" for proto, port, _, _ in entries[:5])
            remed = f"Bind {exe} to 127.0.0.1, or block inbound via UFW ({deny}{' ...' if len(entries) > 5 else ''}), or add the ports to exposed_ports_whitelist."
        findings.append(
            Finding(
                id=f"network:proc:{exe}:{sev.lower()}",
                category="network",
                severity=sev,
                title=f"[IN] {exe_label} exposes {len(entries)} ports outside whitelist ({policy})",
                detail=f"Process: {proc_label} | Ports: {', '.join(ports)} | Status: {policy} | Whitelist: {sorted(whitelist)}",
                remediation=remed,
                source=source,
            )
        )

    for proto, port, item, ev in singles:
        findings.append(
            Finding(
                id=f"network:port:{proto}:{port}",
                category="network",
                severity=ev["alert_severity"],
                title=ev["title"],
                detail=f"Process: {item['proc'] or 'unknown'} | Role: {ev['role']} | Status: {ev['policy']} | Whitelist: {sorted(whitelist)}",
                remediation=ev["remediation"],
                source=source,
            )
        )
    findings.sort(key=lambda f: -Severity.rank(f.severity))
    return findings


_WIN_WLAN_PROFILE_RE = re.compile(
    r"^\s*(?:All User Profile|Profil Tous les utilisateurs)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
_WIN_WLAN_AUTH_RE = re.compile(r"^\s*(?:Authentication|Authentification)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_WIN_WLAN_CIPHER_RE = re.compile(r"^\s*(?:Cipher|Chiffrement)\s*:\s*(.+?)\s*$", re.IGNORECASE)


def _extract_windows_wlan_profile_names(profiles_out: str) -> list[str]:
    """Extract unique saved Wi-Fi profile names from `netsh wlan show profiles` output (EN/FR)."""
    names: list[str] = []
    seen: set[str] = set()
    for line in (profiles_out or "").splitlines():
        m = _WIN_WLAN_PROFILE_RE.match(line)
        if not m:
            continue
        name = m.group(1).strip()
        if not name or name.lower() in {"<none>", "<aucun>"} or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def _is_windows_wlan_profile_insecure(detail_out: str) -> bool:
    """Return True if `netsh wlan show profile` details indicate Open authentication or WEP/None cipher."""
    for line in (detail_out or "").splitlines():
        m_auth = _WIN_WLAN_AUTH_RE.match(line)
        if m_auth and m_auth.group(1).strip().lower() in {"open", "ouverte", "ouvert"}:
            return True
        m_cipher = _WIN_WLAN_CIPHER_RE.match(line)
        if m_cipher:
            cipher = m_cipher.group(1).strip().lower()
            if cipher in {"wep", "none", "aucun", "aucune"} or cipher.startswith("wep"):
                return True
    return False


def _parse_windows_wlan_profiles(profiles_out: str, details_by_name: dict[str, str]) -> dict:
    """Parse Windows WLAN profile listing and per-profile details for Open/WEP networks."""
    profiles = _extract_windows_wlan_profile_names(profiles_out)
    insecure_profiles: list[str] = []
    for name in profiles:
        detail = (details_by_name or {}).get(name, "")
        if detail and _is_windows_wlan_profile_insecure(detail):
            insecure_profiles.append(name)
            if len(insecure_profiles) >= 15:
                break
    return {
        "profiles_count": len(profiles),
        "insecure_profiles": insecure_profiles[:15],
    }


def _parse_linux_wireless(nmcli_out: str, bt_out: str) -> dict:
    """Parse Linux `nmcli` saved Wi-Fi profiles and `bluetoothctl show` controller state."""
    wifi_profiles_count = 0
    insecure_profiles: list[str] = []
    seen_insecure: set[str] = set()

    for line in (nmcli_out or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.rsplit(":", 2)
        if len(parts) != 3:
            continue
        raw_name, conn_type, security = parts
        ctype = conn_type.strip().lower()
        if ctype not in {"802-11-wireless", "wifi"}:
            continue
        wifi_profiles_count += 1
        name = raw_name.replace("\\:", ":").strip()
        sec = security.strip().lower()
        if sec in {"", "--", "none", "wep"}:
            label = name or "<unnamed>"
            if label not in seen_insecure:
                seen_insecure.add(label)
                insecure_profiles.append(label)

    bt_text = bt_out or ""
    bluetooth_powered = bool(re.search(r"^\s*Powered:\s*yes\b", bt_text, re.MULTILINE | re.IGNORECASE))
    bluetooth_discoverable = bool(re.search(r"^\s*Discoverable:\s*yes\b", bt_text, re.MULTILINE | re.IGNORECASE))
    return {
        "wifi_profiles_count": wifi_profiles_count,
        "insecure_profiles": insecure_profiles[:15],
        "bluetooth_powered": bluetooth_powered,
        "bluetooth_discoverable": bluetooth_discoverable,
    }


def _collect_wireless_posture() -> dict:
    """Collect read-only local Wi-Fi profile security and Bluetooth adapter posture across OSes."""
    wifi_profiles_count = 0
    insecure_wifi: list[str] = []
    bluetooth_state = "unavailable"
    bluetooth_discoverable = False

    if os.name == "nt":
        profiles_res = run_cmd(["netsh", "wlan", "show", "profiles"], timeout=5)
        if profiles_res.returncode == 0 and profiles_res.stdout.strip():
            profile_names = _extract_windows_wlan_profile_names(profiles_res.stdout)
            details_by_name: dict[str, str] = {}
            for name in profile_names[:15]:
                # Never pass key=clear: only inspect authentication/cipher metadata.
                detail_res = run_cmd(["netsh", "wlan", "show", "profile", f"name={name}"], timeout=3)
                if detail_res.returncode == 0 and detail_res.stdout:
                    details_by_name[name] = detail_res.stdout
            parsed_wlan = _parse_windows_wlan_profiles(profiles_res.stdout, details_by_name)
            wifi_profiles_count = parsed_wlan["profiles_count"]
            insecure_wifi = parsed_wlan["insecure_profiles"]

        try:
            import winreg  # type: ignore[import-not-found]

            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\bthserv",
                ) as key:
                    start_val, _ = winreg.QueryValueEx(key, "Start")
                    if start_val in (2, 3):
                        bluetooth_state = "enabled"
                    elif start_val == 4:
                        bluetooth_state = "disabled"
                    else:
                        bluetooth_state = "unknown"
            except OSError:
                pass

            if bluetooth_state == "enabled":
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters",
                    ) as bth_key:
                        for val_name in ("Discoverable", "InquiryEnable"):
                            try:
                                val, _ = winreg.QueryValueEx(bth_key, val_name)
                                if val == 1:
                                    bluetooth_discoverable = True
                                    break
                            except OSError:
                                continue
                except OSError:
                    pass
        except ImportError:
            pass

        return {
            "wifi_profiles_count": wifi_profiles_count,
            "insecure_wifi": insecure_wifi,
            "bluetooth_state": bluetooth_state,
            "bluetooth_discoverable": bluetooth_discoverable,
        }

    if sys.platform == "darwin":
        if which("defaults"):
            res = run_cmd(
                ["defaults", "read", "/Library/Preferences/com.apple.Bluetooth", "ControllerPowerState"],
                timeout=4,
            )
            if res.returncode == 0:
                val = res.stdout.strip()
                if val == "1":
                    bluetooth_state = "powered"
                elif val == "0":
                    bluetooth_state = "off"
                else:
                    bluetooth_state = "unknown"
            if bluetooth_state == "powered":
                dres = run_cmd(
                    ["defaults", "read", "/Library/Preferences/com.apple.Bluetooth", "DiscoverableState"],
                    timeout=4,
                )
                if dres.returncode == 0 and dres.stdout.strip() == "1":
                    bluetooth_discoverable = True
        return {
            "wifi_profiles_count": wifi_profiles_count,
            "insecure_wifi": insecure_wifi,
            "bluetooth_state": bluetooth_state,
            "bluetooth_discoverable": bluetooth_discoverable,
        }

    nmcli_out = ""
    if which("nmcli"):
        res = run_cmd(["nmcli", "-t", "-f", "NAME,TYPE,SECURITY", "connection", "show"], timeout=5)
        if res.returncode == 0 and res.stdout:
            nmcli_out = res.stdout

    bt_out = ""
    if which("bluetoothctl"):
        bt_res = run_cmd(["bluetoothctl", "show"], timeout=4)
        if bt_res.returncode == 0 and bt_res.stdout:
            bt_out = bt_res.stdout

    parsed_linux = _parse_linux_wireless(nmcli_out, bt_out)
    wifi_profiles_count = parsed_linux["wifi_profiles_count"]
    insecure_wifi = parsed_linux["insecure_profiles"]
    bluetooth_discoverable = parsed_linux["bluetooth_discoverable"]
    if bt_out.strip() and "no default controller" not in bt_out.lower():
        bluetooth_state = "powered" if parsed_linux["bluetooth_powered"] else "off"

    return {
        "wifi_profiles_count": wifi_profiles_count,
        "insecure_wifi": insecure_wifi,
        "bluetooth_state": bluetooth_state,
        "bluetooth_discoverable": bluetooth_discoverable,
    }


def run_check(config: dict) -> CheckResult:
    """Inspect exposed listening sockets and firewall activation state."""
    net_cfg = config.get("network", {})
    whitelist = expand_port_whitelist(net_cfg.get("exposed_ports_whitelist", [80, 443]))
    outbound_whitelist = expand_port_whitelist(net_cfg.get("outbound_ports_whitelist", [53, 80, 123, 443]))
    if os.name == "nt":
        # Independent read-only queries: start them together instead of one after another.
        prefetch: list[tuple[list[str], int]] = [
            (["ipconfig"], 6),
            (["netstat", "-ano"], 15),
            (["netsh", "advfirewall", "show", "allprofiles", "state"], 10),
            (["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"], 4),
        ]
        _ps = which("powershell") or which("pwsh")
        if _ps:
            prefetch.append(([_ps, "-NoProfile", "-NonInteractive", "-Command", _CHECK_WINDOWS_FIREWALL_PF_CMD], 15))
        prefetch_cmds(prefetch)
    virtual_ips = _detect_virtual_switch_ips()
    fw_meta: dict = {}
    if os.name == "nt":
        listeners, sock_tool, available = _scan_windows_sockets()
        fw_findings, fw_tool, fw_meta = _check_windows_firewall(whitelist)
    elif sys.platform == "darwin":
        listeners, sock_tool, available = _scan_macos_sockets()
        fw_findings, fw_tool, fw_meta = _check_macos_firewall()
    else:
        listeners, sock_tool, available = _scan_linux_sockets()
        fw_findings, fw_tool, fw_meta = _check_linux_firewall(whitelist)

    findings: list[Finding] = list(fw_findings)
    scope_rank = {"wildcard": 4, "interface": 3, "virtual-switch": 2, "link-local": 1}
    seen_exposed: dict[tuple[str, int], tuple[dict, str]] = {}
    for item in listeners:
        scope = _classify_bind_scope(str(item["addr"]), virtual_ips)
        if scope == "loopback":
            continue
        key = (str(item["proto"]).lower(), int(item["port"]))
        prev = seen_exposed.get(key)
        if prev is None or scope_rank.get(scope, 0) > scope_rank.get(prev[1], 0):
            seen_exposed[key] = (item, scope)

    actionable_items: list[dict] = []
    actionable: list[tuple[str, int, dict, dict]] = []
    exposed_details: list[dict] = []
    for (proto, port), (item, scope) in sorted(seen_exposed.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        ev = _evaluate_socket_exposure(item, scope, whitelist, fw_meta)
        exposed_details.append(
            {
                "proto": proto,
                "addr": item["addr"],
                "port": port,
                "proc": item["proc"],
                "scope": scope,
                "role": ev["role"],
                "policy": ev["policy"],
                "whitelisted": port in whitelist,
            }
        )
        if ev["alert_severity"] is not None:
            actionable_items.append(item)
            actionable.append((proto, port, item, ev))

    findings.extend(_build_port_findings(actionable, whitelist, sock_tool))

    outbound_conns = _scan_outbound_connections()
    egress_findings, annotated_outbound = _evaluate_outbound_connections(outbound_conns, outbound_whitelist)
    findings.extend(egress_findings)

    fw_out_policy = str(fw_meta.get("outbound_policy") or "Unknown")
    if fw_out_policy == "Allow":
        findings.append(
            Finding(
                id="network:egress:default-allow",
                category="network",
                severity=Severity.INFO,
                title="[OUT] Firewall default outbound policy is Allow (standard workstation default)",
                detail="Outbound connections are allowed by default; explicit Zero-Trust egress filtering is not enforced.",
                remediation="For Zero-Trust egress hardening, configure outbound firewall rules to block default egress and allow only required ports/applications.",
                source=fw_tool,
            )
        )

    outbound_shell_conns = [c for c in annotated_outbound if c.get("status") == "Reverse Shell"]
    outbound_nonstandard_count = sum(1 for c in annotated_outbound if c.get("status") == "Non-Standard Port")

    tunnels, clients_installed = _collect_vpn_posture()
    if tunnels:
        digest = _short_hash([f"{t['provider']}:{t['interface']}" for t in tunnels])
        findings.append(
            Finding(
                id=f"network:vpn:active:{digest}",
                category="network",
                severity=Severity.INFO,
                title=f"Active VPN tunnel(s) detected ({len(tunnels)}, hash {digest})",
                detail="; ".join(
                    f"{t['provider']} ({t['interface']}: {', '.join(t['ips'][:2])})"
                    + (f" DNS: {', '.join(t['dns'][:2])}" if t["dns"] else "")
                    for t in tunnels[:8]
                ),
                remediation="Informational baseline; verify unexpected VPN tunnels or DNS split-tunnel leaks in --diff.",
                source="vpn",
            )
        )

    wireless_meta = _collect_wireless_posture()
    insecure_wifi = wireless_meta["insecure_wifi"]
    if insecure_wifi:
        findings.append(
            Finding(
                id="network:wifi:insecure-profile",
                category="network",
                severity=Severity.MEDIUM,
                title=f"{len(insecure_wifi)} insecure (Open/WEP) saved Wi-Fi profile(s)",
                detail=f"Insecure SSIDs: {', '.join(insecure_wifi)}",
                remediation="Remove open or WEP Wi-Fi profiles (netsh wlan delete profile / nmcli connection delete) so devices do not auto-join unencrypted networks.",
                source="wireless",
            )
        )
    if wireless_meta["bluetooth_discoverable"]:
        findings.append(
            Finding(
                id="network:bluetooth:discoverable",
                category="network",
                severity=Severity.LOW,
                title="Bluetooth adapter is in discoverable mode",
                detail=f"Bluetooth state: {wireless_meta['bluetooth_state']} (discoverable=True)",
                remediation="Disable Bluetooth discoverability when not pairing a device.",
                source="wireless",
            )
        )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = (
        f"{len(listeners)} socket(s), {len(exposed_details)} non-loopback, "
        f"{len(actionable_items)} requiring review"
    )

    return CheckResult(
        name="network",
        category="network",
        status=status,
        summary=summary,
        tool_used=f"{sock_tool} + {fw_tool}",
        available=available,
        findings=findings,
        metadata={
            "total_listeners": len(listeners),
            "exposed_ports": sorted({item["port"] for item, _ in seen_exposed.values()}),
            "exposed_details": exposed_details,
            "unexpected_count": len(actionable_items),
            **fw_meta,
            "vpn_tunnels": tunnels,
            "vpn_count": len(tunnels),
            "vpn_clients_installed": clients_installed,
            "outbound_connections": annotated_outbound[:60],
            "outbound_count": len(annotated_outbound),
            "outbound_shell_conns": outbound_shell_conns[:20],
            "outbound_shell_count": len(outbound_shell_conns),
            "outbound_nonstandard_count": outbound_nonstandard_count,
            "outbound_policy": fw_out_policy,
            "wireless": wireless_meta,
        },
    )
