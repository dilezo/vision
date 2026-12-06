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
            meta["fw_active"] = True
            meta["fw_known_rules"] = True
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
                "from_private": True,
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
                rules.append({"target": tok_s, "port": port, "proto": proto, "action": "ALLOW", "source": "zone", "from_any": True, "from_private": True})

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
_WIN_BUILTIN_NONESSENTIAL_PORTS: set[int] = {67, 500, 547, 1900, 2869, 3540, 3702, 4500, 5353, 5355, 5357, 7680}
_LINUX_DISCOVERY_PORTS: set[int] = {5353, 5355, 1900}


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
    is_win = platform_os == "nt"
    default_scope = not is_win
    fw_source = "Get-NetFirewallPortFilter" if is_win else "firewall"

    for r in rules:
        pr = str(r.get("proto") or "any").strip().lower()
        raw_port = r.get("port")
        if raw_port is None or (isinstance(raw_port, str) and not raw_port.strip().isdigit()):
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
                        title=f"OS-required DHCP client inbound rule not whitelisted: {p}/{pr.upper()} ({scope_lbl})",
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

        is_optional = (is_win and p in _WIN_BUILTIN_NONESSENTIAL_PORTS) or (
            not is_win and p in _LINUX_DISCOVERY_PORTS
        )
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
                        title=f"Firewall allows optional non-essential port {p}/{pr.upper()} ({scope_lbl})",
                        detail=f"Rule: {src_name} | Whitelist: {sorted(whitelist)}",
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
                    title=f"Firewall allows inbound port {p}/{pr.upper()} outside whitelist ({scope_lbl})",
                    detail=f"Rule: {src_name} | Whitelist: {sorted(whitelist)}",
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
            title=f"Firewall inbound rules baseline ({len(enriched)} rule(s), hash {digest})",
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
        pf_cmd = (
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
                                title=f"{allow_count} enabled inbound Allow rules in Windows Firewall",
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
                                title=f"Windows Firewall explicit inbound ports baseline ({len(rules)} rule(s), hash {digest})",
                                detail=", ".join(sorted({str(r["target"]) for r in rules})[:15]),
                                remediation="Any newly opened explicit inbound firewall port will appear in the diff.",
                                source="Get-NetFirewallPortFilter",
                            )
                        )
                        findings.extend(eval_findings)
            except (json.JSONDecodeError, ValueError, TypeError):
                pass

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
            "title": f"DHCP client socket listening on {proto_base.upper()}/{port} (not in whitelist)",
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
            "title": f"OpenSSH server (sshd) listening on TCP/{port} on a Windows workstation",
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
                "title": f"Windows RPC port {proto_base.upper()}/{port} reachable (firewall off or open)",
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
                "title": f"Windows SMB/NetBIOS port {proto_base.upper()}/{port} exposed in Public firewall",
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
                "title": f"Windows ICS DNS proxy ({proto_base.upper()}/53) is exposed in Public firewall",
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
                "title": "LLMNR multicast name resolution is active on UDP/5355",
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
                "title": f"VMware Auth Daemon listening on {proto_base.upper()}/{port} ({item.get('addr', '')})",
                "remediation": (
                    f"Block inbound in PowerShell (Admin): New-NetFirewallRule -DisplayName 'Block VMware Auth {port}' "
                    f"-Direction Inbound -Protocol TCP -LocalPort {port} -Action Block (or stop VMAuthdService if remote VM access is unneeded)."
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
                "title": f"macOS AirPlay Receiver listening on {proto_base.upper()}/{port}",
                "remediation": "Disable 'AirPlay Receiver' in System Settings -> General -> AirDrop & Handoff if not needed.",
            }

    svc_label = exe or "this service"
    if port == 3389:
        remed = (
            f"Disable Remote Desktop if unneeded, or restrict {proto_base.upper()}/3389 to VPN or trusted IPs in the firewall"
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
        "title": f"Exposed port outside whitelist: {proto.upper()}/{port} ({item.get('addr', '')})",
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
                title=f"{exe_label} exposes {len(entries)} ports outside whitelist ({policy})",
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


def run_check(config: dict) -> CheckResult:
    """Inspect exposed listening sockets and firewall activation state."""
    whitelist = set(int(p) for p in config.get("network", {}).get("exposed_ports_whitelist", [80, 443]))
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
        },
    )
