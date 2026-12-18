"""Cross-platform environment detection and optional tool installer for Vision."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

from vision_core import runner as _runner
from vision_core.models import Finding, Report, Severity
from vision_core.runner import which as _which_tool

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


# HardeningKitty is published on GitHub only (Install-Module finds nothing on the PSGallery).
# This mirrors the project's documented install (latest release -> Modules\HardeningKitty\<ver>)
# but targets the CurrentUser module path so no Administrator rights are needed, and exits 1
# on failure instead of printing a non-terminating error and returning 0.
_HARDENINGKITTY_INSTALL_PS = (
    "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
    "try { "
    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
    "$rel = Invoke-RestMethod -UseBasicParsing 'https://api.github.com/repos/scipag/HardeningKitty/releases/latest'; "
    "$tmp = Join-Path $env:TEMP ('hardeningkitty-' + [guid]::NewGuid()); "
    "New-Item -ItemType Directory -Path $tmp | Out-Null; "
    "$zip = Join-Path $tmp 'hk.zip'; "
    "Invoke-WebRequest -UseBasicParsing -Uri $rel.zipball_url -OutFile $zip; "
    "Expand-Archive -Path $zip -DestinationPath $tmp -Force; "
    "$src = (Get-ChildItem -Path $tmp -Directory | Select-Object -First 1).FullName; "
    "$psd1 = Join-Path $src 'HardeningKitty.psd1'; "
    "$ver = (Import-PowerShellDataFile -Path $psd1).ModuleVersion; "
    "$dest = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ('WindowsPowerShell\\Modules\\HardeningKitty\\' + $ver); "
    "New-Item -ItemType Directory -Force -Path $dest | Out-Null; "
    "Copy-Item -Path $psd1, (Join-Path $src 'HardeningKitty.psm1'), (Join-Path $src 'lists') -Destination $dest -Recurse -Force; "
    "Remove-Item -Path $tmp -Recurse -Force; "
    "Write-Host ('HardeningKitty ' + $ver + ' installed to ' + $dest) "
    "} catch { Write-Host ('HardeningKitty installation failed: ' + $_.Exception.Message); exit 1 }"
)
def _build_sysinternals_install_ps(zip_name: str, verify_exe: str, label: str) -> str:
    """Build a PowerShell installer downloading official Sysinternals ZIP and verifying Microsoft signature."""
    return (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "$tmp = Join-Path $env:TEMP ('sysinternals-' + [guid]::NewGuid()); "
        "try { "
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
        "New-Item -ItemType Directory -Path $tmp | Out-Null; "
        f"$zip = Join-Path $tmp '{zip_name}'; "
        f"Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/{zip_name}' -OutFile $zip; "
        "$ext = Join-Path $tmp 'extracted'; "
        "Expand-Archive -Path $zip -DestinationPath $ext -Force; "
        f"$sig = Get-AuthenticodeSignature -FilePath (Join-Path $ext '{verify_exe}'); "
        "if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*Microsoft Corporation*') { "
        f"throw ('{label} failed Microsoft Authenticode verification: ' + $sig.Status) "
        "}; "
        "$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); "
        "$dest = if ($isAdmin) { Join-Path $env:ProgramFiles 'Sysinternals' } else { Join-Path $env:LOCALAPPDATA 'Sysinternals' }; "
        "$scope = if ($isAdmin) { 'Machine' } else { 'User' }; "
        "New-Item -ItemType Directory -Force -Path $dest | Out-Null; "
        "Copy-Item -Path (Join-Path $ext '*') -Destination $dest -Recurse -Force; "
        "$cur = [Environment]::GetEnvironmentVariable('Path', $scope); "
        "$parts = if ($cur) { @($cur.Split(';') | Where-Object { $_ }) } else { @() }; "
        "if ($parts -notcontains $dest) { "
        "[Environment]::SetEnvironmentVariable('Path', (($parts + $dest) -join ';'), $scope) "
        "}; "
        f"Write-Host ('{label} installed and Authenticode-verified to ' + $dest) "
        "} catch { "
        f"Write-Host ('{label} installation failed: ' + $_.Exception.Message); exit 1 "
        "} finally { "
        "if (Test-Path $tmp) { Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue } "
        "}"
    )


_SYSMON_INSTALL_PS = _build_sysinternals_install_ps("Sysmon.zip", "Sysmon64.exe", "Sysinternals Sysmon")
_AUTORUNS_INSTALL_PS = _build_sysinternals_install_ps("Autoruns.zip", "autorunsc64.exe", "Sysinternals Autoruns")

_SCRIPT_LABELS = {
    _HARDENINGKITTY_INSTALL_PS: "<download latest scipag/HardeningKitty release into the CurrentUser module path>",
    _SYSMON_INSTALL_PS: "<download Sysmon.zip from download.sysinternals.com, verify Microsoft signature, install to Sysinternals>",
    _AUTORUNS_INSTALL_PS: "<download Autoruns.zip from download.sysinternals.com, verify Microsoft signature, install to Sysinternals>",
}

TOOL_INSTALL_CATALOG: dict[str, dict] = {
    "trivy": {
        "display_name": "Trivy",
        "module": "cve",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("trivy",),
        "match_tokens": ("trivy",),
        "official_url": "https://trivy.dev/latest/getting-started/installation/",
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
        "module": "hardening",
        "supported_os": ("linux", "macos"),
        "binaries": ("lynis",),
        "match_tokens": ("lynis",),
        "official_url": "https://cisofy.com/lynis/",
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
        "module": "appsec",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("gitleaks",),
        "match_tokens": ("gitleaks",),
        "official_url": "https://github.com/gitleaks/gitleaks#installing",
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
        "module": "appsec",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("osv-scanner",),
        "match_tokens": ("osv-scanner",),
        "official_url": "https://google.github.io/osv-scanner/installation/",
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
        "module": "appsec",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("semgrep",),
        "match_tokens": ("semgrep",),
        "official_url": "https://semgrep.dev/docs/getting-started/quickstart/",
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
        "module": "appsec",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("hadolint",),
        "match_tokens": ("hadolint",),
        "official_url": "https://github.com/hadolint/hadolint#install",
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
        "module": "crypto",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("ssh-audit",),
        "match_tokens": ("ssh-audit",),
        "official_url": "https://github.com/jtesta/ssh-audit",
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
        "module": "storage",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("smartctl",),
        "match_tokens": ("smartmontools", "smartctl"),
        "official_url": "https://www.smartmontools.org/wiki/Download",
        "commands": {
            "windows": ["winget", "install", "--id", "smartmontools.smartmontools", "-e"],
            "linux_apt": ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "smartmontools"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "--setopt=install_weak_deps=False", "smartmontools"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "smartmontools"],
            "linux_apk": ["sudo", "apk", "add", "smartmontools"],
            "macos": ["brew", "install", "smartmontools"],
        },
    },
    "sysmon": {
        "display_name": "Sysinternals Sysmon",
        "module": "runtime",
        "supported_os": ("windows", "linux"),
        "binaries": ("sysmon64", "sysmon"),
        "match_tokens": ("sysmon",),
        "official_url": "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
        "commands": {
            "windows": [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                _SYSMON_INSTALL_PS,
            ],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
        "note": (
            "Installs Microsoft Sysinternals Sysmon; afterwards, register the Sysmon service "
            "manually with a config (e.g. 'sysmon64 -accepteula -i sysmonconfig.xml')."
        ),
    },
    "hardeningkitty": {
        "display_name": "HardeningKitty",
        "module": "hardening",
        "supported_os": ("windows",),
        "binaries": (),
        "match_tokens": ("hardeningkitty",),
        "official_url": "https://github.com/scipag/HardeningKitty",
        "commands": {
            "windows": [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                _HARDENINGKITTY_INSTALL_PS,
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
        "module": "hardening",
        "supported_os": ("linux",),
        "binaries": ("oscap",),
        "match_tokens": ("openscap", "oscap"),
        "official_url": "https://www.open-scap.org/getting-started/",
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
        "module": "persistence",
        "supported_os": ("windows",),
        "binaries": ("autorunsc64", "autorunsc"),
        "match_tokens": ("autorunsc",),
        "official_url": "https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns",
        "commands": {
            "windows": [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                _AUTORUNS_INSTALL_PS,
            ],
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
    },
    "skillspector": {
        "display_name": "SkillSpector",
        "module": "ai",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("skillspector",),
        "match_tokens": ("skillspector",),
        "official_url": "https://github.com/NVIDIA/skillspector",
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
        "module": "ai",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("snyk-agent-scan", "mcp-scan"),
        "match_tokens": ("snyk-agent-scan", "mcp-scan"),
        "official_url": "https://github.com/snyk/agent-scan",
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
        "module": "containers",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("docker",),
        "match_tokens": ("docker",),
        "official_url": "https://docs.docker.com/get-started/get-docker/",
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
        "module": "backups",
        "supported_os": ("windows", "linux", "macos"),
        "binaries": ("restic",),
        "match_tokens": ("backups:restic", "restic cli", "restic"),
        "official_url": "https://restic.readthedocs.io/en/latest/020_installation.html",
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
        "module": "backups",
        "supported_os": ("linux", "macos"),
        "binaries": ("borg",),
        "match_tokens": ("backups:borg", "borgbackup", "borg cli"),
        "official_url": "https://borgbackup.readthedocs.io/en/stable/installation.html",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "borgbackup"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "borgbackup"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "borg"],
            "linux_apk": ["sudo", "apk", "add", "borgbackup"],
            "macos": ["brew", "install", "borgbackup"],
        },
    },
    "pingcastle": {
        "display_name": "PingCastle",
        "module": "hardening",
        "supported_os": ("windows",),
        "binaries": ("PingCastle", "PingCastle.exe"),
        "match_tokens": ("pingcastle",),
        "official_url": "https://www.pingcastle.com/download/",
        "commands": {
            "windows": None,
            "linux_apt": None,
            "linux_dnf": None,
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
        "manual_note": "Download PingCastle from the official site and place PingCastle.exe on PATH.",
    },
    "rkhunter": {
        "display_name": "Rootkit Hunter (rkhunter)",
        "module": "runtime",
        "supported_os": ("linux",),
        "binaries": ("rkhunter",),
        "match_tokens": ("runtime:linux:rootkit", "rkhunter"),
        "official_url": "https://rkhunter.sourceforge.net/",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "rkhunter"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "--setopt=install_weak_deps=False", "rkhunter"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "rkhunter"],
            "linux_apk": None,
            "macos": None,
        },
    },
    "chkrootkit": {
        "display_name": "chkrootkit",
        "module": "runtime",
        "supported_os": ("linux",),
        "binaries": ("chkrootkit",),
        "match_tokens": ("chkrootkit",),
        "official_url": "https://www.chkrootkit.org/",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "chkrootkit"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "--setopt=install_weak_deps=False", "chkrootkit"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "chkrootkit"],
            "linux_apk": None,
            "macos": None,
        },
    },
    "linux-ad-audit": {
        "display_name": "FreeIPA / Samba AD Audit",
        "module": "hardening",
        "supported_os": ("linux",),
        "binaries": ("ipa-healthcheck", "samba-tool"),
        "match_tokens": ("hardening:linux:ad-audit", "ipa-healthcheck", "samba-tool"),
        "official_url": "https://github.com/freeipa/freeipa-healthcheck",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "freeipa-healthcheck"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "freeipa-healthcheck"],
            "linux_pacman": None,
            "linux_apk": None,
            "macos": None,
        },
    },
    "needrestart": {
        "display_name": "needrestart",
        "module": "updates",
        "supported_os": ("linux",),
        "binaries": ("needrestart",),
        "match_tokens": ("updates:linux:needrestart", "needrestart"),
        "official_url": "https://github.com/liske/needrestart",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "needrestart"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "needrestart"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "needrestart"],
            "linux_apk": None,
            "macos": None,
        },
    },
    "aide": {
        "display_name": "AIDE (File Integrity Monitoring)",
        "module": "hardening",
        "supported_os": ("linux",),
        "binaries": ("aide",),
        "match_tokens": ("hardening:linux:aide", "aide"),
        "official_url": "https://aide.github.io/",
        "commands": {
            "windows": None,
            "linux_apt": ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "aide"],
            "linux_dnf": ["sudo", "dnf", "install", "-y", "--setopt=install_weak_deps=False", "aide"],
            "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "aide"],
            "linux_apk": ["sudo", "apk", "add", "aide"],
            "macos": None,
        },
    },
}


def _detect_current_os() -> str:
    """Return normalized current OS identifier: 'windows', 'macos', or 'linux'."""
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _is_tool_installed(tool_key: str, entry: dict, current_os: str) -> bool:
    """Detect whether an optional tool is installed without spawning slow shells."""
    if current_os == "windows":
        if tool_key == "sysmon":
            # On Windows, having sysmon.exe on PATH without registering the Sysmon64/Sysmon
            # service does not provide telemetry, so inspect the registered Windows service.
            try:
                import winreg  # type: ignore[import-not-found]

                for svc_name in ("Sysmon64", "Sysmon"):
                    try:
                        with winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            rf"SYSTEM\CurrentControlSet\Services\{svc_name}",
                        ):
                            return True
                    except OSError:
                        continue
            except Exception:
                pass
            return False
        if tool_key == "hardeningkitty":
            module_roots = [Path(p) for p in os.environ.get("PSModulePath", "").split(os.pathsep) if p.strip()]
            module_roots += [
                Path.home() / "Documents" / "WindowsPowerShell" / "Modules",
                Path.home() / "Documents" / "PowerShell" / "Modules",
                Path("C:/Program Files/WindowsPowerShell/Modules"),
                Path("C:/Program Files/PowerShell/Modules"),
            ]
            if any((root / "HardeningKitty").is_dir() for root in module_roots):
                return True

    binaries = entry.get("binaries", ())
    # runner.which also looks in WinGet Links/Packages and MSI folders not yet on this PATH.
    if any(_which_tool(b) for b in binaries):
        return True

    return False


_READINESS_STATUS_ORDER = {
    "not_installed": 0,
    "installed": 1,
    "not_applicable": 2,
}


def collect_tool_readiness(pkg_mgr: str | None = None, current_os: str | None = None) -> list[dict]:
    """Collect OS-aware readiness status for all optional tools in TOOL_INSTALL_CATALOG."""
    mgr = pkg_mgr or detect_os_pkg_manager()
    os_name = current_os or _detect_current_os()
    items: list[dict] = []

    for tool_key, entry in TOOL_INSTALL_CATALOG.items():
        supported_os = tuple(entry.get("supported_os", ()))
        module = str(entry.get("module", ""))
        display_name = str(entry["display_name"])
        official_url = str(entry.get("official_url", ""))

        if os_name not in supported_os:
            status = "not_applicable"
            cmd_str = ""
            note = ""
        else:
            installed = _is_tool_installed(tool_key, entry, os_name)
            status = "installed" if installed else "not_installed"
            cmd = _resolve_install_cmd(entry, mgr)
            cmd_str = _format_cmd(cmd) if cmd else ""
            note = entry.get("note", "") if cmd is not None else (entry.get("manual_note") or entry.get("note", ""))

        items.append(
            {
                "tool": tool_key,
                "display_name": display_name,
                "module": module,
                "supported_os": list(supported_os),
                "status": status,
                "install_cmd_str": cmd_str,
                "official_url": official_url,
                "note": note,
            }
        )

    items.sort(
        key=lambda item: (
            _READINESS_STATUS_ORDER.get(item["status"], 9),
            item["module"],
            item["display_name"].lower(),
        )
    )
    return items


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
    cmd = [_SCRIPT_LABELS.get(arg, arg) for arg in cmd]
    if os.name == "nt":
        return subprocess.list2cmdline(cmd)
    parts: list[str] = []
    for arg in cmd:
        if arg and re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", arg):
            parts.append(arg)
        else:
            parts.append("'" + arg.replace("'", "'\"'\"'") + "'")
    return " ".join(parts)


def get_install_guidance(finding: Finding, pkg_mgr: str | None = None) -> dict | None:
    """Return OS-aware install command, official docs URL, and quick CLI hint for a NOT INSTALLED finding."""
    if finding.severity != Severity.NOT_INSTALLED:
        return None
    mgr = pkg_mgr or detect_os_pkg_manager()
    haystack = f"{finding.id} {finding.title}".lower()
    py_exe = "python" if os.name == "nt" else "python3"
    quick_cmd = f"{py_exe} vision.py --install-missing"

    for tool_key, entry in TOOL_INSTALL_CATALOG.items():
        tokens = entry.get("match_tokens", ())
        if any(tok.lower() in haystack for tok in tokens):
            cmd = _resolve_install_cmd(entry, mgr)
            cmd_str = _format_cmd(cmd) if cmd else ""
            note = entry.get("note", "") if cmd is not None else (entry.get("manual_note") or entry.get("note", ""))
            return {
                "tool": tool_key,
                "display_name": entry["display_name"],
                "install_cmd_str": cmd_str,
                "official_url": entry.get("official_url", ""),
                "note": note,
                "quick_cmd": quick_cmd,
                "pkg_mgr": mgr,
            }
    return None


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
                            "official_url": entry.get("official_url", ""),
                            "pkg_mgr": pkg_mgr,
                            "note": entry.get("note", "")
                            if _resolve_install_cmd(entry, pkg_mgr) is not None
                            else (entry.get("manual_note") or entry.get("note", "")),
                        }
                    )
    return missing


def _read_windows_registry_paths() -> list[str]:
    """Read Machine and User PATH entries from the Windows Registry (no subprocess)."""
    if os.name != "nt":
        return []
    entries: list[str] = []
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    locations = (
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        (winreg.HKEY_CURRENT_USER, r"Environment"),
    )
    for hive, subkey in locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                val, _ = winreg.QueryValueEx(key, "Path")
                if isinstance(val, str):
                    for part in val.split(";"):
                        expanded = os.path.expandvars(part.strip().strip('"'))
                        if expanded:
                            entries.append(expanded)
        except OSError:
            continue
    return entries


def _known_tool_bin_dirs() -> list[str]:
    """Return well-known user/system tool bin directories that exist on disk."""
    candidates: list[str] = []
    home = Path.home()
    if os.name == "nt":
        pf_roots = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramW6432", ""),
        ]
        for root in pf_roots:
            if not root:
                continue
            candidates.append(str(Path(root) / "WinGet" / "Links"))
            candidates.append(str(Path(root) / "Docker" / "Docker" / "resources" / "bin"))
            candidates.append(str(Path(root) / "Sysinternals"))
        local_app = os.environ.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
        candidates.append(str(Path(local_app) / "Microsoft" / "WinGet" / "Links"))
        candidates.append(str(Path(local_app) / "Sysinternals"))
        candidates.append(str(home / ".local" / "bin"))
        try:
            user_scripts = sysconfig.get_path("scripts", "nt_user")
            if user_scripts:
                candidates.append(user_scripts)
        except Exception:
            pass
        prog_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        candidates.append(str(Path(prog_data) / "chocolatey" / "bin"))
        candidates.append(str(home / "scoop" / "shims"))
    else:
        candidates.extend(
            [
                str(home / ".local" / "bin"),
                "/opt/homebrew/bin",
                "/opt/homebrew/sbin",
                "/usr/local/bin",
                "/snap/bin",
            ]
        )

    existing: list[str] = []
    for raw in candidates:
        try:
            if raw and Path(raw).is_dir():
                existing.append(raw)
        except OSError:
            continue
    return existing


def refresh_process_path() -> list[str]:
    """Append newly registered OS/user/tool PATH directories in-process and reset cached lookups."""
    current_raw = os.environ.get("PATH", "")
    current_parts = [p for p in current_raw.split(os.pathsep) if p]

    def _norm(p: str) -> str:
        normed = os.path.normpath(p.strip().strip('"'))
        return os.path.normcase(normed) if os.name == "nt" else normed

    seen = {_norm(p) for p in current_parts}
    candidates = [*_read_windows_registry_paths(), *_known_tool_bin_dirs()]
    added: list[str] = []
    for cand in candidates:
        key = _norm(cand)
        if not key or key in seen:
            continue
        seen.add(key)
        current_parts.append(cand)
        added.append(cand)

    if added:
        os.environ["PATH"] = os.pathsep.join(current_parts)

    which_cache = getattr(_runner, "_WIN_WHICH_CACHE", None)
    if isinstance(which_cache, dict):
        which_cache.clear()

    return added


_PIPX_PKG_MGR_CMDS: dict[str, list[str]] = {
    "linux_apt": ["sudo", "apt-get", "install", "-y", "pipx"],
    "linux_dnf": ["sudo", "dnf", "install", "-y", "pipx"],
    "linux_pacman": ["sudo", "pacman", "-S", "--noconfirm", "python-pipx"],
    "macos": ["brew", "install", "pipx"],
}


def _pipx_env() -> dict[str, str]:
    """Environment for pipx subprocesses, working around two Windows pitfalls.

    1. Microsoft Store Python transparently redirects writes under %LOCALAPPDATA% into its
       package sandbox, while uv (pipx's default backend when present) writes to the real
       path: the venv is created in one place and looked up in the other.
    2. pipx passes its home as UV_PROJECT before creating it, and uv >= 0.12 aborts with
       "Project directory ... does not exist" on a first run.

    Pinning PIPX_HOME outside AppData (~/.local/pipx, pipx's historical default) and creating
    it beforehand avoids both. An explicit PIPX_HOME set by the user is kept.
    """
    env = dict(os.environ)
    if os.name == "nt" and not env.get("PIPX_HOME", "").strip():
        env["PIPX_HOME"] = str(Path.home() / ".local" / "pipx")
    home = env.get("PIPX_HOME", "").strip()
    if home:
        try:
            Path(home).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    return env


def _resolve_pipx_command() -> list[str] | None:
    """Return runnable pipx command prefix ('pipx' or 'python -m pipx') if available."""
    if shutil.which("pipx"):
        return ["pipx"]
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pipx", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            env=_pipx_env(),
        )
        if proc.returncode == 0:
            return [sys.executable, "-m", "pipx"]
    except OSError:
        pass
    return None


def _pipx_install_candidates(pkg_mgr: str) -> list[list[str]]:
    """Return ordered candidate commands to install pipx for the detected package manager."""
    candidates: list[list[str]] = []
    os_cmd = _PIPX_PKG_MGR_CMDS.get(pkg_mgr)
    if os_cmd:
        candidates.append(list(os_cmd))
    candidates.append([sys.executable, "-m", "pip", "install", "--user", "pipx"])
    return candidates


def _ensure_pipx_installed(pkg_mgr: str, auto_yes: bool = False) -> list[str] | None:
    """Ensure pipx is available, offering to bootstrap it automatically when missing."""
    existing = _resolve_pipx_command()
    if existing is not None:
        return existing

    candidates = [
        cmd
        for cmd in _pipx_install_candidates(pkg_mgr)
        if shutil.which(cmd[0]) or Path(cmd[0]).is_file()
    ]
    if not candidates:
        print("[Installer] pipx is required for Python CLI scanners, and no installer command was found.")
        return None

    if not auto_yes:
        try:
            sys.stdout.flush()
            answer = input(
                f"pipx is required for Python CLI scanners. Install pipx now using `{_format_cmd(candidates[0])}`? [Y/n]: "
            ).strip().lower()
        except EOFError:
            print("\n[Installer] Skipped pipx installation.")
            return None
        if answer not in {"", "y", "yes"}:
            print("[Installer] Skipped pipx installation.")
            return None

    for cand in candidates:
        print(f"[Installer] Installing pipx: {_format_cmd(cand)}")
        try:
            proc = subprocess.run(cand, check=False)
        except KeyboardInterrupt:
            print("\n[Installer] pipx installation interrupted.")
            return None
        except OSError as exc:
            print(f"[Installer] Failed to execute pipx installer ({_format_cmd(cand)}): {exc}")
            continue

        if proc.returncode == 0:
            pipx_cmd = _resolve_pipx_command()
            if pipx_cmd is not None:
                try:
                    subprocess.run(
                        [*pipx_cmd, "ensurepath"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                        env=_pipx_env(),
                    )
                except OSError:
                    pass
                refresh_process_path()
                print("[Installer] pipx installed successfully.")
                return pipx_cmd

    print("[Installer] Failed to install pipx automatically.")
    return None


_WINGET_ADMIN_USER_SCOPE_CODES = {2316632189, -1978335107}
# APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE: package already installed, no newer version.
_WINGET_ALREADY_INSTALLED_CODES = {2316632107, -1978335189}
# APPINSTALLER_CLI_ERROR_INSTALLER_HASH_MISMATCH: upstream manifest hash differs from downloaded file.
_WINGET_HASH_MISMATCH_CODES = {2316632081, -1978335215}


def _run_interactive_install_loop(
    installable: list[dict],
    auto_yes: bool = False,
    pkg_mgr: str | None = None,
) -> int:
    """Prompt per tool ([y]es / [n]o / [a]ll / [q]uit) and execute native install commands."""
    resolved_pkg_mgr = pkg_mgr or detect_os_pkg_manager()
    install_all = auto_yes
    overall_rc = 0
    pipx_prefix: list[str] | None = None
    pipx_checked = False
    winget_admin_blocked: list[dict] = []
    winget_hash_mismatch: list[dict] = []

    for item in installable:
        raw_cmd = item["install_cmd"]
        assert raw_cmd is not None
        cmd = list(raw_cmd)

        if not install_all:
            try:
                sys.stdout.flush()
                answer = input(
                    f"Install {item['display_name']} using `{_format_cmd(cmd)}`? [y]es / [n]o / [a]ll / [q]uit [y/N]: "
                ).strip().lower()
            except EOFError:
                print("\n[Installer] Installation aborted.")
                refresh_process_path()
                return overall_rc

            if answer in {"q", "quit"}:
                print("[Installer] Stopped by user.")
                break
            if answer in {"a", "all"}:
                install_all = True
            elif answer not in {"y", "yes"}:
                print(f"[Installer] Skipped {item['display_name']}.")
                continue

        run_env: dict[str, str] | None = None
        if cmd[0] == "pipx":
            run_env = _pipx_env()
            if not pipx_checked:
                pipx_prefix = _ensure_pipx_installed(resolved_pkg_mgr, auto_yes=install_all)
                pipx_checked = True
            if not pipx_prefix:
                print(f"[Installer] Skipping {item['display_name']} because pipx is not available.")
                overall_rc = 1
                continue
            cmd = [*pipx_prefix, *cmd[1:]]

        if not shutil.which(cmd[0]) and not Path(cmd[0]).is_file():
            print(f"[Installer] Required command '{cmd[0]}' not found on PATH; skipping {item['display_name']}.")
            overall_rc = 1
            continue

        print(f"[Installer] Running: {_format_cmd(cmd)}")
        is_winget = Path(cmd[0]).stem.lower() == "winget"
        try:
            proc = subprocess.run(cmd, check=False, env=run_env)
            if proc.returncode == 0:
                refresh_process_path()
                print(f"[Installer] {item['display_name']} installed successfully.")
            elif is_winget and proc.returncode in _WINGET_ALREADY_INSTALLED_CODES:
                refresh_process_path()
                print(
                    f"[Installer] {item['display_name']} is already installed (no newer version); "
                    "in-process PATH refreshed."
                )
            elif is_winget and proc.returncode in _WINGET_HASH_MISMATCH_CODES:
                winget_hash_mismatch.append(item)
                print(
                    f"[Installer] {item['display_name']} failed WinGet SHA-256 hash verification (0x8A150011): "
                    "upstream manifest is out of sync with the vendor download."
                )
                overall_rc = 1
            elif is_winget and proc.returncode in _WINGET_ADMIN_USER_SCOPE_CODES:
                handled = False
                if "--scope" not in cmd:
                    machine_cmd = [*cmd, "--scope", "machine"]
                    print(
                        f"[Installer] {item['display_name']} hit WinGet admin/user-scope restriction (0x8A15007D); "
                        "retrying with --scope machine..."
                    )
                    try:
                        retry_proc = subprocess.run(machine_cmd, check=False)
                        if retry_proc.returncode == 0:
                            refresh_process_path()
                            print(f"[Installer] {item['display_name']} installed successfully (machine scope).")
                            handled = True
                        elif retry_proc.returncode in _WINGET_ALREADY_INSTALLED_CODES:
                            refresh_process_path()
                            print(
                                f"[Installer] {item['display_name']} is already installed (no newer version); "
                                "in-process PATH refreshed."
                            )
                            handled = True
                        elif retry_proc.returncode in _WINGET_HASH_MISMATCH_CODES:
                            winget_hash_mismatch.append(item)
                            print(
                                f"[Installer] {item['display_name']} machine-scope retry failed WinGet SHA-256 hash "
                                "verification (0x8A150011): upstream manifest is out of sync with vendor download."
                            )
                            overall_rc = 1
                            handled = True
                        elif retry_proc.returncode in _WINGET_ADMIN_USER_SCOPE_CODES:
                            winget_admin_blocked.append(item)
                            print(
                                f"[Installer] {item['display_name']} is blocked by WinGet because it targets user "
                                "scope from an Administrator terminal."
                            )
                            overall_rc = 1
                            handled = True
                        else:
                            print(
                                f"[Installer] {item['display_name']} machine-scope retry exited with code "
                                f"{retry_proc.returncode}."
                            )
                            overall_rc = 1
                            handled = True
                    except OSError as exc:
                        print(f"[Installer] Failed machine-scope retry for {item['display_name']}: {exc}")
                if not handled:
                    winget_admin_blocked.append(item)
                    print(
                        f"[Installer] {item['display_name']} is blocked by WinGet because it targets user scope "
                        "from an Administrator terminal."
                    )
                    overall_rc = 1
            else:
                print(f"[Installer] {item['display_name']} installer exited with code {proc.returncode}.")
                overall_rc = 1
        except OSError as exc:
            print(f"[Installer] Failed to execute installer for {item['display_name']}: {exc}")
            overall_rc = 1
        except KeyboardInterrupt:
            print(f"\n[Installer] Interrupted during {item['display_name']}; remaining tools skipped.")
            return 130

    if winget_admin_blocked:
        names = ", ".join(item["display_name"] for item in winget_admin_blocked)
        print(
            "\n[Installer] WinGet admin-context hint (error 0x8A15007D / 2316632189):\n"
            f"  Blocked tools: {names}\n"
            "  WinGet refuses to install or update user-scoped / portable packages from an elevated Administrator shell.\n"
            "  Fix: open a standard (non-Administrator) PowerShell window and run:\n"
            "    python vision.py --install-missing --yes\n"
            r"  Note: if a tool is already installed in user scope (%LOCALAPPDATA%\Microsoft\WinGet\Links), open a fresh terminal so PATH picks it up."
        )

    if winget_hash_mismatch:
        names = ", ".join(item["display_name"] for item in winget_hash_mismatch)
        urls = [
            f"    - {item['display_name']}: {item['official_url']}"
            for item in winget_hash_mismatch
            if item.get("official_url")
        ]
        url_block = "\n" + "\n".join(urls) if urls else ""
        print(
            "\n[Installer] WinGet manifest hash mismatch hint (error 0x8A150011 / 2316632081):\n"
            f"  Affected tools: {names}\n"
            "  The upstream WinGet manifest hash does not match the vendor archive (common on unversioned downloads),\n"
            "  and WinGet blocks bypassing hash checks from an Administrator terminal.\n"
            "  Fix: run `winget source update` and retry, or install directly from the vendor's official page:"
            f"{url_block}"
        )

    refresh_process_path()
    return overall_rc


def prompt_missing_prelaunch(auto_yes: bool = False) -> int:
    """Offer interactive installation of missing optional tools before running --launch scan."""
    if not sys.stdin.isatty() and not auto_yes:
        return 0

    pkg_mgr = detect_os_pkg_manager()
    readiness = collect_tool_readiness()
    installable: list[dict] = []
    for item in readiness:
        if item["status"] != "not_installed":
            continue
        entry = TOOL_INSTALL_CATALOG.get(item["tool"], {})
        cmd = _resolve_install_cmd(entry, pkg_mgr)
        if not cmd:
            continue
        installable.append(
            {
                "tool": item["tool"],
                "display_name": item["display_name"],
                "install_cmd": cmd,
                "official_url": entry.get("official_url", ""),
            }
        )

    if not installable:
        return 0

    names_preview = ", ".join(item["display_name"] for item in installable[:6])
    if len(installable) > 6:
        names_preview += f", +{len(installable) - 6} more"
    print(f"[Setup] {len(installable)} optional scanner(s) not installed ({names_preview}).")

    if auto_yes:
        print(f"[Setup] Installing {len(installable)} missing optional scanner(s)...")
        rc = _run_interactive_install_loop(installable, auto_yes=True, pkg_mgr=pkg_mgr)
        print("")
        return rc

    try:
        sys.stdout.flush()
        review = input(
            "Install missing optional tools before scanning? [a]ll / [y]es (one by one) / [N]o: "
        ).strip().lower()
    except EOFError:
        print("", flush=True)
        return 0

    if review in {"a", "all"}:
        print("")
        rc = _run_interactive_install_loop(installable, auto_yes=True, pkg_mgr=pkg_mgr)
        print("")
        return rc
    if review in {"y", "yes"}:
        print("")
        rc = _run_interactive_install_loop(installable, auto_yes=False, pkg_mgr=pkg_mgr)
        print("")
        return rc
    print("[Setup] Skipping optional tool installation — starting scan...", flush=True)
    return 0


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

    install_all = auto_yes
    if not install_all and len(installable) > 1:
        print("")
        try:
            sys.stdout.flush()
            choice = input(
                f"Install all {len(installable)} tools at once or pick one by one? [a]ll / [y]es (one by one) / [N]o: "
            ).strip().lower()
        except EOFError:
            print("\n[Installer] Cancelled.")
            return 0
        if choice in {"a", "all"}:
            install_all = True
        elif choice not in {"y", "yes"}:
            print("[Installer] Cancelled.")
            return 0

    print("")
    return _run_interactive_install_loop(
        installable,
        auto_yes=install_all,
        pkg_mgr=installable[0].get("pkg_mgr"),
    )
