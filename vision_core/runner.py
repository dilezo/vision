"""Safe subprocess execution helpers for wrapping standard CLI tools."""

from __future__ import annotations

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
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return CmdResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except FileNotFoundError:
        return CmdResult(returncode=127, stdout="", stderr=f"Command not found: {args[0]}", not_found=True)
    except OSError as exc:
        return CmdResult(returncode=126, stdout="", stderr=str(exc), not_found=True)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CmdResult(returncode=124, stdout=out, stderr=err, timed_out=True)
