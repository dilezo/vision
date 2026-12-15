"""Safe subprocess execution helpers for wrapping standard CLI tools."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from concurrent.futures import Future, ThreadPoolExecutor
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


# Background prefetch of independent commands: a module announces the commands it is about to
# run, they start in parallel, and the later run_cmd() with identical args returns the result.
_PREFETCH_POOL: ThreadPoolExecutor | None = None
_PREFETCH: dict[tuple[str, ...], Future] = {}
_PREFETCH_LOCK = threading.Lock()


def prefetch_cmds(commands: list[tuple[list[str], int]]) -> None:
    """Start (args, timeout) commands in the background for a later identical run_cmd(args).

    Use only for commands whose output does not depend on anything the caller does in
    between (read-only queries such as Get-HotFix or winget upgrade). A prefetched command
    nobody consumes simply finishes and is discarded.
    """
    global _PREFETCH_POOL
    with _PREFETCH_LOCK:
        if _PREFETCH_POOL is None:
            _PREFETCH_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="vision-prefetch")
        for args, timeout in commands:
            key = tuple(str(a) for a in args)
            if key not in _PREFETCH:
                _PREFETCH[key] = _PREFETCH_POOL.submit(_execute, list(args), timeout)


def run_cmd(args: list[str], timeout: int = 30, cwd: str | None = None) -> CmdResult:
    """Execute a command safely with shell=False, empty stdin, and explicit timeout.

    `cwd` sets the child's working directory; never os.chdir(): checks run in parallel threads.
    """
    if cwd is None:
        with _PREFETCH_LOCK:
            fut = _PREFETCH.pop(tuple(str(a) for a in args), None)
        if fut is not None:
            return fut.result()
    return _execute(args, timeout, cwd)


def _execute(args: list[str], timeout: int, cwd: str | None = None) -> CmdResult:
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
            cwd=cwd,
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
