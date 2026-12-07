"""Cross-platform environment detection and optional tool installer for Vision."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from vision_core.models import Report, Severity

_TRUTHY = {"1", "true", "yes"}


def _is_truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY


def has_graphical_ui() -> bool:
    """Return True when running in an interactive desktop session rather than SSH/headless/CI."""
    if any(os.environ.get(var, "").strip() for var in ("SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT")):
        return False
    if _is_truthy_env("VISION_HEADLESS"):
        return False

    if os.name == "nt":
        return not _is_truthy_env("CI")
    if sys.platform == "darwin":
        return not _is_truthy_env("CI")

    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


TOOL_INSTALL_CATALOG: dict[str, dict] = {
    "trivy": {
        "display_name": "Trivy",
        "match_tokens": ("trivy",),
        "commands": {
            "windows": ["winget", "install", "--id", "AquaSecurity.Trivy", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "trivy"],
            "linux_apk": None,
            "macos": ["brew", "install", "trivy"],
        },
        "manual_note": "On Debian/Ubuntu or RHEL/Fedora, add the official Aqua Security repository or download a release binary from GitHub.",
    },
    "lynis": {
        "display_name": "Lynis",
        "match_tokens": ("lynis",),
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "lynis"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "lynis"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "lynis"],
            "linux_apk": ["sudo", "apk", "add", "lynis"],
            "macos": ["brew", "install", "lynis"],
        },
    },
    "gitleaks": {
        "display_name": "Gitleaks",
        "match_tokens": ("gitleaks",),
        "commands": {
            "windows": ["winget", "install", "--id", "Gitleaks.Gitleaks", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "gitleaks"],
            "linux_apk": ["sudo", "apk", "add", "gitleaks"],
            "macos": ["brew", "install", "gitleaks"],
        },
    },
    "osv-scanner": {
        "display_name": "OSV-Scanner",
        "match_tokens": ("osv-scanner",),
        "commands": {
            "windows": ["winget", "install", "--id", "Google.OSVScanner", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": ["brew", "install", "osv-scanner"],
        },
    },
    "semgrep": {
        "display_name": "Semgrep",
        "match_tokens": ("semgrep",),
        "commands": {
            "windows": ["pipx", "install", "semgrep"],
            "linux_apt": ["pipx", "install", "semgrep"],
            "linux_dnf": ["pipx", "install", "semgrep"],
            "linux_pacman": ["pipx", "install", "semgrep"],
            "linux_apk": ["pipx", "install", "semgrep"],
            "macos": ["brew", "install", "semgrep"],
        },
    },
    "hadolint": {
        "display_name": "Hadolint",
        "match_tokens": ("hadolint",),
        "commands": {
            "windows": ["winget", "install", "--id", "hadolint.hadolint", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": ["brew", "install", "hadolint"],
        },
    },
    "ssh-audit": {
        "display_name": "ssh-audit",
        "match_tokens": ("ssh-audit",),
        "commands": {
            "windows": ["pipx", "install", "ssh-audit"],
            "linux_apt": ["sudo", "apt-get", "install", "-y", "ssh-audit"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "ssh-audit"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "ssh-audit"],
            "linux_apk": ["sudo", "apk", "add", "ssh-audit"],
            "macos": ["brew", "install", "ssh-audit"],
        },
    },
    "smartmontools": {
        "display_name": "smartmontools",
        "match_tokens": ("smartmontools", "smartctl"),
        "commands": {
            "windows": ["winget", "install", "--id", "smartmontools.smartmontools", "-e"],
            "linux_apt": ["sudo", "apt-get", "install", "-y", "smartmontools"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "smartmontools"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "smartmontools"],
            "linux_apk": ["sudo", "apk", "add", "smartmontools"],
            "macos": ["brew", "install", "smartmontools"],
        },
    },
    "sysmon": {
        "display_name": "Sysinternals Sysmon",
        "match_tokens": ("sysmon",),
        "commands": {
            "windows": ["winget", "install", "--id", "Microsoft.Sysinternals.Suite", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
        "note": (
            "Installs Microsoft Sysinternals Suite; afterwards, register the Sysmon service "
            "manually with a config (e.g. 'sysmon64 -accepteula -i sysmonconfig.xml')."
        ),
    },
    "hardeningkitty": {
        "display_name": "HardeningKitty",
        "match_tokens": ("hardeningkitty",),
        "commands": {
            "windows": [
                "powershell",
                "-NoProfile",
                "-Command",
                "Install-Module -Name HardeningKitty -Scope CurrentUser -Force",
            ],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
    },
    "openscap": {
        "display_name": "OpenSCAP",
        "match_tokens": ("openscap", "oscap"),
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "libopenscap8", "ssg-base", "ssg-debderived"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "openscap-scanner", "scap-security-guide"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "openscap", "scap-security-guide"],
            "linux_apk": None,
            "macos": None,
        },
    },
    "autorunsc": {
        "display_name": "Sysinternals Autoruns (autorunsc)",
        "match_tokens": ("autorunsc",),
        "commands": {
            "windows": ["winget", "install", "--id", "Microsoft.Sysinternals.Suite", "-e"],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
    },
    "skillspector": {
        "display_name": "SkillSpector",
        "match_tokens": ("skillspector",),
        "commands": {
            "windows": ["pipx", "install", "skillspector"],
            "linux_apt": ["pipx", "install", "skillspector"],
            "linux_dnf": ["pipx", "install", "skillspector"],
            "linux_pacman": ["pipx", "install", "skillspector"],
            "linux_apk": ["pipx", "install", "skillspector"],
            "macos": ["pipx", "install", "skillspector"],
        },
    },
    "snyk-agent-scan": {
        "display_name": "Snyk Agent Scan",
        "match_tokens": ("snyk-agent-scan", "mcp-scan"),
        "commands": {
            "windows": ["pipx", "install", "snyk-agent-scan"],
            "linux_apt": ["pipx", "install", "snyk-agent-scan"],
            "linux_dnf": ["pipx", "install", "snyk-agent-scan"],
            "linux_pacman": ["pipx", "install", "snyk-agent-scan"],
            "linux_apk": ["pipx", "install", "snyk-agent-scan"],
            "macos": ["pipx", "install", "snyk-agent-scan"],
        },
    },
    "docker": {
        "display_name": "Docker",
        "match_tokens": ("docker",),
        "commands": {
            "windows": ["winget", "install", "--id", "Docker.DockerDesktop", "-e"],
            "linux_apt": ["sudo", "apt-get", "install", "-y", "docker.io"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "docker"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "docker"],
            "linux_apk": ["sudo", "apk", "add", "docker"],
            "macos": ["brew", "install", "--cask", "docker"],
        },
    },
    "restic": {
        "display_name": "Restic Backup CLI",
        "match_tokens": ("backups:restic", "restic cli", "restic"),
        "commands": {
            "windows": ["winget", "install", "--id", "restic.restic", "-e"],
            "linux_apt": ["sudo", "apt-get", "install", "-y", "restic"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "restic"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "restic"],
            "linux_apk": ["sudo", "apk", "add", "restic"],
            "macos": ["brew", "install", "restic"],
        },
    },
    "borg": {
        "display_name": "BorgBackup CLI",
        "match_tokens": ("backups:borg", "borgbackup", "borg cli"),
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "borgbackup"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "borgbackup"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "borg"],
            "linux_apk": ["sudo", "apk", "add", "borgbackup"],
            "macos": ["brew", "install", "borgbackup"],
        },
    },
}


def detect_os_pkg_manager() -> str:
    """Detect the host OS and primary package manager identifier."""
    if os.name == "nt":
        return "windows" if shutil.which("winget") else "windows_no_winget"
    if sys.platform == "darwin":
        return "macos" if shutil.which("brew") else "unknown"
    if shutil.which("apt-get"):
        return "linux_apt"
    if shutil.which("dnf"):
        return "linux_dnf"
    if shutil.which("pacman"):
        return "linux_pacman"
    if shutil.which("apk"):
        return "linux_apk"
    return "unknown"


def _resolve_install_cmd(entry: dict, pkg_mgr: str) -> list[str] | None:
    commands = entry.get("commands", {})
    if pkg_mgr == "windows_no_winget":
        win_cmd = commands.get("windows")
        if win_cmd and win_cmd[0].lower() != "winget":
            return list(win_cmd)
        return None
    if pkg_mgr == "unknown":
        return None
    cmd = commands.get(pkg_mgr)
    return list(cmd) if cmd else None


def _format_cmd(cmd: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(cmd)
    parts: list[str] = []
    for arg in cmd:
        if arg and re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", arg):
            parts.append(arg)
        else:
            parts.append("'" + arg.replace("'", "'\"'\"'") + "'")
    return " ".join(parts)


def detect_missing_tools(report: Report) -> list[dict]:
    """Scan a Report for NOT INSTALLED findings matching TOOL_INSTALL_CATALOG."""
    pkg_mgr = detect_os_pkg_manager()
    seen: set[str] = set()
    missing: list[dict] = []

    for chk in report.checks:
        for finding in chk.findings:
            if finding.severity != Severity.NOT_INSTALLED:
                continue
            haystack = f"{finding.id} {finding.title}".lower()
            for tool_key, entry in TOOL_INSTALL_CATALOG.items():
                if tool_key in seen:
                    continue
                tokens = entry.get("match_tokens", ())
                if any(tok.lower() in haystack for tok in tokens):
                    seen.add(tool_key)
                    missing.append(
                        {
                            "tool": tool_key,
                            "display_name": entry["display_name"],
                            "finding_title": finding.title,
                            "remediation": finding.remediation,
                            "install_cmd": _resolve_install_cmd(entry, pkg_mgr),
                            "pkg_mgr": pkg_mgr,
                            "note": entry.get("note", "")
                            if _resolve_install_cmd(entry, pkg_mgr) is not None
                            else (entry.get("manual_note") or entry.get("note", "")),
                        }
                    )
    return missing


def prompt_and_install_missing(report: Report, auto_yes: bool = False) -> int:
    """List missing optional tools and install them only after explicit user confirmation."""
    missing = detect_missing_tools(report)
    if not missing:
        print("[Installer] No installable missing tools detected.")
        return 0

    print("\n[Installer] Detected missing optional tools:")
    for idx, item in enumerate(missing, start=1):
        cmd = item["install_cmd"]
        print(f"  {idx}. {item['display_name']} ({item['tool']}) — {item['finding_title']}")
        if cmd:
            print(f"     Command: {_format_cmd(cmd)}")
        else:
            remed = item["remediation"] or "No automated package command for this platform."
            print(f"     Manual : {remed}")
        if item.get("note"):
            print(f"     Note   : {item['note']}")

    installable = [item for item in missing if item["install_cmd"]]
    if not installable:
        print("\n[Installer] No automated install commands are available for the detected tools on this platform.")
        return 0

    if not sys.stdin.isatty() and not auto_yes:
        print("\nNon-interactive terminal: re-run interactively with --install-missing or run the commands above manually.")
        return 0

    print("")
    install_all = auto_yes
    overall_rc = 0
    for item in installable:
        cmd = item["install_cmd"]
        assert cmd is not None
        if not install_all:
            try:
                answer = input(
                    f"Install {item['display_name']} using `{_format_cmd(cmd)}`? [y]es / [n]o / [a]ll / [q]uit [y/N]: "
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n[Installer] Installation aborted.")
                return overall_rc

            if answer in {"q", "quit"}:
                print("[Installer] Stopped by user.")
                break
            if answer in {"a", "all"}:
                install_all = True
            elif answer not in {"y", "yes"}:
                print(f"[Installer] Skipped {item['display_name']}.")
                continue

        if not shutil.which(cmd[0]) and not Path(cmd[0]).is_file():
            print(f"[Installer] Required command '{cmd[0]}' not found on PATH; skipping {item['display_name']}.")
            overall_rc = 1
            continue

        print(f"[Installer] Running: {_format_cmd(cmd)}")
        try:
            proc = subprocess.run(cmd, check=False)
            if proc.returncode != 0:
                print(f"[Installer] {item['display_name']} installer exited with code {proc.returncode}.")
                overall_rc = 1
            else:
                print(f"[Installer] {item['display_name']} installed successfully.")
        except OSError as exc:
            print(f"[Installer] Failed to execute installer for {item['display_name']}: {exc}")
            overall_rc = 1

    return overall_rc
