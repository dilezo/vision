"""Network exposure check: listening sockets (0.0.0.0/::) and host firewall status."""

from __future__ import annotations

import csv
import hashlib
import io
import json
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


def _check_linux_firewall(whitelist: set[int]) -> tuple[list[Finding], str, dict]:
    findings: list[Finding] = []
    meta: dict = {}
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
            return findings, "ufw", meta
        if "active" in out:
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
        proto = "any"
        pm = re.match(r"^(\d+)(?:/(tcp|udp))?$", target_base, re.IGNORECASE)
        if pm:
            port = int(pm.group(1))
            proto = (pm.group(2) or "any").lower()
        elif target_clean.lower() == "openssh":
            port = 22
            proto = "tcp"

        from_any = source_clean.lower().startswith("anywhere") or source_clean in {"0.0.0.0/0", "::/0"}
        rules.append(
            {
                "target": target_clean,
                "port": port,
                "proto": proto,
                "action": action_clean,
                "source": source_clean,
                "from_any": from_any,
            }
        )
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
                rules.append({"target": tok_s, "port": port, "proto": proto, "action": "ALLOW", "source": "zone", "from_any": True})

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
            rules.append({"target": tgt, "port": port, "proto": proto, "action": "ALLOW", "source": "zone", "from_any": True})
    return rules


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

    enriched: list[dict] = []
    alerted_ports: set[tuple[str, int]] = set()
    hash_items: list[str] = []

    for r in rules:
        port = r.get("port")
        proto = str(r.get("proto") or "any")
        from_any = bool(r.get("from_any", True))
        whitelisted = (port in whitelist) if port is not None else False
        entry = {**r, "whitelisted": whitelisted}
        enriched.append(entry)
        hash_items.append(f"{r.get('target')}:{r.get('action')}:{r.get('source')}")

        if from_any and port is not None and port not in whitelist:
            key = (proto, int(port))
            if key not in alerted_ports:
                alerted_ports.add(key)
                findings.append(
                    Finding(
                        id=f"network:firewall:open-port:{proto}:{port}",
                        category="network",
                        severity=Severity.MEDIUM,
                        title=f"Firewall ({fw_name}) allows inbound port {port}/{proto} from Anywhere",
                        detail=f"Rule: {r.get('target')} {r.get('action')} {r.get('source')} | Whitelist: {sorted(whitelist)}",
                        remediation=remediation_tpl.format(port=port, proto=proto),
                        source=fw_name,
                    )
                )

    meta["firewall_open_rules"] = enriched[:100]
    meta["firewall_open_count"] = len(enriched)
    digest = _short_hash(hash_items)
    findings.append(
        Finding(
            id=f"network:firewall:rules-baseline:{digest}",
            category="network",
            severity=Severity.INFO,
            title=f"Firewall inbound rules baseline ({len(enriched)} rule(s), hash {digest})",
            detail=", ".join(str(r.get("target")) for r in enriched[:12]),
            remediation="Any newly opened inbound firewall port will appear in the diff.",
            source=fw_name,
        )
    )


def _check_windows_firewall(whitelist: set[int]) -> tuple[list[Finding], str, dict]:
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

        # Collect explicit numeric inbound LocalPort Allow rules for Visibility + diff
        pf_cmd = (
            "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue "
            "| ForEach-Object { $r=$_; $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue "
            "| Where-Object { $_.LocalPort -match '^\\d+$' } "
            "| Select-Object @{N='DisplayName';E={$r.DisplayName}}, Protocol, LocalPort } "
            "| ConvertTo-Json -Compress"
        )
        pf_res = run_cmd([ps_exe, "-NoProfile", "-NonInteractive", "-Command", pf_cmd], timeout=15)
        if pf_res.returncode == 0 and pf_res.stdout.strip():
            try:
                raw_pf = json.loads(pf_res.stdout.strip())
                items = raw_pf if isinstance(raw_pf, list) else [raw_pf]
                rules: list[dict] = []
                seen_rules: set[tuple[int, str, str]] = set()
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    lp = str(it.get("LocalPort", "")).strip()
                    if not lp.isdigit():
                        continue
                    port = int(lp)
                    proto = str(it.get("Protocol") or "any").lower()
                    dname = str(it.get("DisplayName") or "rule").strip()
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
                        "from_any": True,
                        "whitelisted": port in whitelist,
                    })
                if rules:
                    rules.sort(key=lambda r: (int(r["port"]), str(r["proto"]), str(r["source"])))
                    meta["firewall_open_rules"] = rules[:100]
                    meta["firewall_open_count"] = len(rules)
                    digest = _short_hash([f"{r['target']}:{r['source']}" for r in rules])
                    findings.append(
                        Finding(
                            id=f"network:firewall:rules-baseline:{digest}",
                            category="network",
                            severity=Severity.INFO,
                            title=f"Windows Firewall explicit inbound ports baseline ({len(rules)} rule(s), hash {digest})",
                            detail=", ".join(sorted({str(r["target"]) for r in rules})[:15]),
                            remediation="Any newly opened explicit inbound firewall port will appear in the diff.",
                            source="Get-NetFirewallPortFilter",
                        )
                    )
                    sensitive_ports = {21, 23, 3389, 5432, 3306, 6379, 27017, 1433, 11434, 1234, 8188, 2375}
                    alerted_win: set[tuple[str, int]] = set()
                    for r in rules:
                        p = int(r["port"])
                        pr = str(r["proto"])
                        if p in sensitive_ports and p not in whitelist and (pr, p) not in alerted_win:
                            alerted_win.add((pr, p))
                            findings.append(
                                Finding(
                                    id=f"network:firewall:open-port:{pr}:{p}",
                                    category="network",
                                    severity=Severity.MEDIUM,
                                    title=f"Windows Firewall allows inbound sensitive port {p}/{pr}",
                                    detail=f"Rule: {r['source']} | Whitelist: {sorted(whitelist)}",
                                    remediation=f"Disable or scope the inbound firewall rule for port {p}/{pr} if remote access is unnecessary.",
                                    source="Get-NetFirewallPortFilter",
                                )
                            )
            except (json.JSONDecodeError, ValueError):
                pass

    return findings, "netsh advfirewall", meta


def run_check(config: dict) -> CheckResult:
    """Inspect exposed listening sockets and firewall activation state."""
    whitelist = set(int(p) for p in config.get("network", {}).get("exposed_ports_whitelist", [22, 80, 443]))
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
