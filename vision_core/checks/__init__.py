"""Registry of all supervision check modules."""

from __future__ import annotations

from typing import Callable

from vision_core.checks.ai import run_check as check_ai
from vision_core.checks.appsec import run_check as check_appsec
from vision_core.checks.backups import run_check as check_backups
from vision_core.checks.browsers import run_check as check_browsers
from vision_core.checks.containers import run_check as check_containers
from vision_core.checks.crypto import run_check as check_crypto
from vision_core.checks.cve import run_check as check_cve
from vision_core.checks.databases import run_check as check_databases
from vision_core.checks.hardening import run_check as check_hardening
from vision_core.checks.network import run_check as check_network
from vision_core.checks.persistence import run_check as check_persistence
from vision_core.checks.runtime import run_check as check_runtime
from vision_core.checks.storage import run_check as check_storage
from vision_core.checks.system import run_check as check_system
from vision_core.checks.updates import run_check as check_updates
from vision_core.models import CheckResult

CheckFn = Callable[[dict], CheckResult]

CHECK_REGISTRY: list[tuple[str, CheckFn]] = [
    ("system", check_system),
    ("storage", check_storage),
    ("updates", check_updates),
    ("network", check_network),
    ("crypto", check_crypto),
    ("databases", check_databases),
    ("cve", check_cve),
    ("containers", check_containers),
    ("appsec", check_appsec),
    ("ai", check_ai),
    ("browsers", check_browsers),
    ("hardening", check_hardening),
    ("persistence", check_persistence),
    ("backups", check_backups),
    ("runtime", check_runtime),
]

MODULE_DESCRIPTIONS: dict[str, str] = {
    "system": "Audits OS release & End-Of-Life status, NTP clock synchronization, Python runtime, and mounted disk utilization.",
    "storage": "Monitors physical RAM/Swap pressure, root inode usage, CPU load average, kernel OOM kills, software RAID/ZFS pools, and drive S.M.A.R.T. health.",
    "updates": "Checks pending OS & security updates (apt, dnf, apk, HotFix, winget, softwareupdate, brew) and active pending-reboot kernel/OS flags.",
    "network": "Audits non-loopback listening sockets correlated with virtual switches (WSL/VMware/Docker), active VPN tunnels (WireGuard/OpenVPN/Tailscale/ZeroTier/IPsec), and firewall inbound rules (UFW, firewalld, Windows Firewall, macOS).",
    "crypto": "Evaluates OpenSSH version & config, Post-Quantum Cryptography (CLASSICAL / HYBRID / HYBRID ENFORCED) for SSH & TLS targets, and local certificate expirations.",
    "databases": "Detects local & containerized database engines (PostgreSQL, MySQL/MariaDB, Redis, MongoDB) without credentials, checks EOL versions, exposed ports, and config hardening.",
    "cve": "Scans running container images (and optional Linux rootfs) via Trivy for fixable HIGH and CRITICAL CVEs.",
    "containers": "Audits running Docker containers for 0.0.0.0 port bindings bypassing host firewalls and dangerous --privileged configurations.",
    "appsec": "Runs opt-in application security scans on configured repo paths: SCA (osv-scanner/trivy fs), secrets (gitleaks), IaC/Docker (trivy config/hadolint), and on-demand SAST (--sast).",
    "ai": "Inventories local AI CLIs (Ollama, Claude, Codex, Gemini, LM Studio), checks exposed inference ports, audits MCP configs, and scans agent SKILL.md/.mdc files (plus optional skillspector / snyk-agent-scan).",
    "browsers": "Audits installed Chrome, Edge, Brave, and Firefox extensions (baseline + high-risk permissions), forced enterprise/malware browser policies, and active system/PAC proxies.",
    "hardening": "Verifies OS & workstation security controls: permissions, sysctl, /tmp sticky bit, LUKS, Secure Boot, Lynis (Linux); UAC, RDP/NLA, SMBv1, LSA RunAsPPL, HVCI, BitLocker, Guest/local accounts (Windows); FileVault, SIP, Gatekeeper (macOS).",
    "persistence": "Tracks SHA-256 baselines and binary trust across startup services, Run/RunOnce keys, AppInit_DLLs/Winlogon/IFEO, ld.so.preload/LD_PRELOAD, DYLD_INSERT_LIBRARIES, scheduled tasks/crons, admins, and SSH keys.",
    "backups": "Monitors local backup directories and local Restic repository snapshots to confirm backups are configured, non-empty, and fresher than max_age_hours.",
    "runtime": "Inspects active non-OS processes & binary signatures (WinVerifyTrust/codesign/dpkg/rpm), systemd failures, Defender/XProtect/IDS/auditd health, and authentication failure spikes.",
}
