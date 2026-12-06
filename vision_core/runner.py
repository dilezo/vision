"""Safe subprocess execution helpers for wrapping standard CLI tools."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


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


def which(cmd: str) -> str | None:
    """Locate an executable on PATH without shell expansion."""
    return shutil.which(cmd)


def run_cmd(args: list[str], timeout: int = 30) -> CmdResult:
    """Execute a command safely with shell=False, empty stdin, and explicit timeout."""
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
