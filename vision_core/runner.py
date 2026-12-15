"""Safe subprocess execution helpers for wrapping standard CLI tools."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CmdResult:
    """Normalized subprocess execution outcome."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False


def _decode_bytes(raw: bytes | str | None) -> str:
    """Decode subprocess bytes trying strict UTF-8 first, then Windows OEM/ANSI codepages."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if os.name == "nt":
        oem_cp = None
        try:
            import ctypes
            oem_cp = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        except Exception:
            oem_cp = None
        for enc in [c for c in (oem_cp, "cp850", "cp1252") if c]:
            try:
                return raw.decode(enc)
            except (LookupError, UnicodeDecodeError):
                continue
    return raw.decode("utf-8", errors="replace")


_WIN_WHICH_CACHE: dict[str, str | None] = {}


def _windows_extra_dirs() -> list[Path]:
    """Install locations that WinGet/MSI packages commonly use without updating this PATH."""
    local = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    pf = [Path(p) for p in {os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramW6432", "")} if p]
    dirs = [local / "Microsoft" / "WinGet" / "Links"]
    for root in pf:
        dirs += [root / "smartmontools" / "bin", root / "restic", root / "Trivy"]
    return dirs


def _windows_fallback_which(cmd: str) -> str | None:
    """Find `cmd` in WinGet Links/Packages and well-known Program Files folders.

    WinGet "portable" packages (restic, trivy, gitleaks...) are unpacked under
    %LOCALAPPDATA%\\Microsoft\\WinGet\\Packages\\<id>\\ with a versioned file name such as
    restic_0.20.0_windows_amd64.exe; the unversioned alias in WinGet\\Links is only created
    when symlinks are allowed. MSI packages (smartmontools) add their folder to the machine
    PATH, which already-open terminals do not see until restarted.
    """
    key = cmd.lower()
    if key in _WIN_WHICH_CACHE:
        return _WIN_WHICH_CACHE[key]
    stem = key[:-4] if key.endswith(".exe") else key
    found: str | None = None
    for d in _windows_extra_dirs():
        cand = d / f"{stem}.exe"
        if cand.is_file():
            found = str(cand)
            break
    if found is None:
        pkgs = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "Microsoft" / "WinGet" / "Packages"
        try:
            pkg_dirs = sorted(p for p in pkgs.iterdir() if p.is_dir())
        except OSError:
            pkg_dirs = []
        for pkg in pkg_dirs:
            matches: list[Path] = []
            for pattern in (f"{stem}.exe", f"{stem}_*.exe", f"{stem}-*.exe", f"*/{stem}.exe"):
                matches = sorted(pkg.glob(pattern))
                if matches:
                    break
            if matches:
                found = str(matches[-1])
                break
    _WIN_WHICH_CACHE[key] = found
    return found


def which(cmd: str) -> str | None:
    """Locate an executable on PATH without shell expansion (plus WinGet/MSI locations on Windows)."""
    hit = shutil.which(cmd)
    if hit or os.name != "nt" or any(sep in cmd for sep in ("/", "\\")):
        return hit
    return _windows_fallback_which(cmd)


def run_cmd(args: list[str], timeout: int = 30) -> CmdResult:
    """Execute a command safely with shell=False, empty stdin, and explicit timeout."""
    if os.name == "nt" and args and not shutil.which(args[0]):
        # Bare tool names found only through the WinGet/MSI fallback must be run by full path.
        resolved = which(args[0])
        if resolved:
            args = [resolved, *args[1:]]
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=False,
            timeout=timeout,
            shell=False,
        )
        return CmdResult(
            returncode=proc.returncode,
            stdout=_decode_bytes(proc.stdout),
            stderr=_decode_bytes(proc.stderr),
        )
    except FileNotFoundError:
        return CmdResult(returncode=127, stdout="", stderr=f"Command not found: {args[0]}", not_found=True)
    except OSError as exc:
        return CmdResult(returncode=126, stdout="", stderr=str(exc), not_found=True)
    except subprocess.TimeoutExpired as exc:
        return CmdResult(
            returncode=124,
            stdout=_decode_bytes(exc.stdout),
            stderr=_decode_bytes(exc.stderr),
            timed_out=True,
        )
