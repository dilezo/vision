"""Network exposure check: listening sockets (0.0.0.0/::) and host firewall status."""

from __future__ import annotations

import csv
import io
import os
import re
import sys

from vision_core.models import CheckResult, Finding, Severity
from vision_core.runner import run_cmd, which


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
    clean = addr.split("%")[0].strip().lower()
    if clean in {"127.0.0.1", "::1", "localhost"} or clean.startswith("127."):
        return False
    return clean in {"0.0.0.0", "::", "*", ":::"} or not clean.startswith("127.")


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


def _windows_pid_map() -> dict[str, str]:
    mapping: dict[str, str] = {}
    res = run_cmd(["tasklist", "/FO", "CSV", "/NH"], timeout=10)
    if res.returncode != 0 or not res.stdout.strip():
        return mapping
    for row in csv.reader(io.StringIO(res.stdout)):
        if len(row) >= 2 and row[1].strip().isdigit():
            mapping[row[1].strip()] = row[0].strip()
    return mapping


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


def _check_macos_firewall() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}
    fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if not os.path.exists(fw_bin):
        return findings, "none", meta
    res = run_cmd([fw_bin, "--getglobalstate"], timeout=8)
    out = (res.stdout + res.stderr).strip()
    meta["macos_firewall"] = out[:120]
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


def _check_linux_firewall() -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    if which("ufw"):
        res = run_cmd(["ufw", "status"], timeout=10)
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
            return findings, "ufw"
        if "active" in out:
            return findings, "ufw"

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
        return findings, "firewalld"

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
            return findings, "nftables"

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
    return findings, "none"


def _check_windows_firewall() -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}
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
        ps_res = run_cmd(
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop | Measure-Object).Count",
            ],
            timeout=12,
        )
        if ps_res.returncode == 0 and ps_res.stdout.strip().isdigit():
            allow_count = int(ps_res.stdout.strip())
            meta["windows_inbound_allow_rules"] = allow_count
            if allow_count > 150:
                findings.append(
                    Finding(
                        id="network:firewall:windows-allow-rules-high",
                        category="network",
                        severity=Severity.INFO,
                        title=f"{allow_count} enabled inbound Allow rules in Windows Firewall",
                        detail="Large number of inbound Allow rules detected.",
                        remediation="Review enabled inbound rules via Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True.",
                        source="Get-NetFirewallRule",
                    )
                )

    return findings, "netsh advfirewall", meta


def run_check(config: dict) -> CheckResult:
    """Inspect exposed listening sockets and firewall activation state."""
    whitelist = set(int(p) for p in config.get("network", {}).get("exposed_ports_whitelist", [22, 80, 443]))
    fw_meta: dict = {}
    if os.name == "nt":
        listeners, sock_tool, available = _scan_windows_sockets()
        fw_findings, fw_tool, fw_meta = _check_windows_firewall()
    elif sys.platform == "darwin":
        listeners, sock_tool, available = _scan_macos_sockets()
        fw_findings, fw_tool, fw_meta = _check_macos_firewall()
    else:
        listeners, sock_tool, available = _scan_linux_sockets()
        fw_findings, fw_tool = _check_linux_firewall()

    findings: list[Finding] = list(fw_findings)
    seen_exposed: dict[tuple[str, int], dict] = {}
    for item in listeners:
        if _is_exposed_addr(item["addr"]):
            key = (item["proto"], item["port"])
            if key not in seen_exposed:
                seen_exposed[key] = item

    unexpected: list[dict] = []
    for (proto, port), item in sorted(seen_exposed.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        if port not in whitelist:
            unexpected.append(item)
            # On Windows/macOS, standard RPC/NetBIOS/mDNS/AirPlay/ephemeral ports are flagged as MEDIUM to reduce noise
            is_ephemeral_desktop = (os.name == "nt" and (port >= 49152 or port in {135, 139, 445, 5353, 5355})) or (
                sys.platform == "darwin" and (port >= 49152 or port in {5000, 5353, 7000})
            )
            sev = Severity.MEDIUM if is_ephemeral_desktop else Severity.HIGH
            findings.append(
                Finding(
                    id=f"network:port:{proto}:{port}",
                    category="network",
                    severity=sev,
                    title=f"Exposed port outside whitelist: {proto.upper()}/{port} ({item['addr']})",
                    detail=f"Process: {item['proc'] or 'unknown'} | Whitelist: {sorted(whitelist)}",
                    remediation=f"Bind to 127.0.0.1, block via firewall, or add {port} to exposed_ports_whitelist.",
                    source=sock_tool,
                )
            )

    status = Severity.highest([f.severity for f in findings], default=Severity.OK)
    summary = (
        f"{len(listeners)} listening socket(s), {len(seen_exposed)} exposed (0.0.0.0/::), "
        f"{len(unexpected)} outside whitelist"
    )

    exposed_details = [
        {
            "proto": item["proto"],
            "addr": item["addr"],
            "port": item["port"],
            "proc": item["proc"],
            "whitelisted": item["port"] in whitelist,
        }
        for (_, _), item in sorted(seen_exposed.items(), key=lambda kv: (kv[0][1], kv[0][0]))
    ]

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
            "exposed_ports": sorted({item["port"] for item in seen_exposed.values()}),
            "exposed_details": exposed_details,
            "unexpected_count": len(unexpected),
            **fw_meta,
        },
    )
