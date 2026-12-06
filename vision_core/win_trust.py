"""Cross-platform binary path parsing, offline signature verification, and Win32 process enumeration."""

from __future__ import annotations

import os
import plistlib
import re
import stat
import sys
from pathlib import Path

from vision_core.runner import run_cmd, which

_SUSPICIOUS_WIN_MARKERS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
)

_SUSPICIOUS_POSIX_MARKERS = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/private/tmp/",
    "/users/shared/",
)


def is_windows_system_path(path_str: str) -> bool:
    """Return True if path resides inside core Windows OS / SystemApps directories (excluding Temp)."""
    low = os.path.expandvars(path_str or "").replace("/", "\\").lower()
    if "\\windows\\temp\\" in low:
        return False
    return (
        "\\windows\\system32\\" in low
        or "\\windows\\syswow64\\" in low
        or "\\windows\\winsxs\\" in low
        or "\\windows\\servicing\\" in low
        or "\\windows\\systemapps\\" in low
        or "\\windows\\immersivecontrolpanel\\" in low
        or "\\windows\\systemresources\\" in low
        or low.endswith("\\windows\\explorer.exe")
    )


def _has_appx_package_signature(file_path: str) -> bool:
    """Return True if a WindowsApps MSIX/UWP package carries AppxSignature.p7x (or TrustedInstaller ACL)."""
    norm = os.path.expandvars(file_path or "").replace("/", "\\")
    low = norm.lower()
    marker = "\\program files\\windowsapps\\"
    idx = low.find(marker)
    if idx == -1:
        return False
    rest = norm[idx + len(marker) :]
    pkg_name = rest.split("\\", 1)[0]
    if not pkg_name:
        return False
    pkg_root = Path(norm[: idx + len(marker)] + pkg_name)
    try:
        return (pkg_root / "AppxSignature.p7x").is_file()
    except PermissionError:
        return True
    except OSError:
        return False


def extract_executable_path(raw_cmd: str) -> str | None:
    """Extract and normalize the target executable path from a service/Run command string."""
    if not raw_cmd:
        return None
    s = raw_cmd.strip()
    if s.startswith("\\??\\"):
        s = s[4:]
    if s.lower().startswith("\\systemroot\\"):
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        s = sysroot + s[len("\\systemroot"):]
    s = os.path.expandvars(s).strip()

    if os.name == "nt":
        if re.match(r"^(?:system32|syswow64)\\", s, re.IGNORECASE):
            sysroot = os.environ.get("SystemRoot", r"C:\Windows")
            s = f"{sysroot}\\{s}"
        if s.startswith('"'):
            end_q = s.find('"', 1)
            if end_q > 1:
                return s[1:end_q].strip()
        m = re.match(
            r"^([a-zA-Z]:\\[^\"<>|?*]+?\.(?:exe|dll|sys|scr|com|bat|cmd|ps1|vbs))\b",
            s,
            re.IGNORECASE,
        )
        if m:
            return m.group(1).strip()
        # Handle bare executable without explicit extension or arguments
        tok = s.split()[0] if s.split() else ""
        if re.match(r"^[a-zA-Z]:\\", tok):
            return tok
        if tok.startswith("/"):
            return tok
        return None

    if s.startswith('"'):
        end_q = s.find('"', 1)
        if end_q > 1:
            return s[1:end_q].strip()
    tok = s.split()[0] if s.split() else ""
    return tok if tok.startswith("/") else None


def has_unquoted_service_spaces(raw_cmd: str) -> bool:
    """Detect Windows unquoted ImagePath strings with spaces before .exe (privilege escalation risk)."""
    if os.name != "nt" or not raw_cmd:
        return False
    s = os.path.expandvars(raw_cmd.strip())
    if s.startswith('"') or ".exe" not in s.lower():
        return False
    m = re.match(r"^([a-zA-Z]:\\[^\"<>|?*]+?\.exe)(?:\s|$)", s, re.IGNORECASE)
    if not m:
        return False
    exe_part = m.group(1)
    return " " in exe_part


def is_suspicious_exec_path(path_str: str) -> tuple[bool, str]:
    """Check whether an executable path points into high-risk temp/download/public directories."""
    if not path_str:
        return False, ""
    expanded = os.path.expandvars(path_str).strip()
    if os.name == "nt":
        low = expanded.replace("/", "\\").lower()
        for marker in _SUSPICIOUS_WIN_MARKERS:
            if marker in low:
                return True, marker.strip("\\")
        return False, ""
    low = expanded.lower()
    for marker in _SUSPICIOUS_POSIX_MARKERS:
        if low.startswith(marker) or marker in low:
            return True, marker.strip("/")
    return False, ""


def _winverifytrust_offline(file_path: str) -> str:
    """Call WinVerifyTrust with WTD_REVOKE_NONE & WTD_CACHE_ONLY_URL_RETRIEVAL (100% offline)."""
    import ctypes
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    action_guid = _GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    fi = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), file_path, None, None)
    wd = _WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    wd.dwUIChoice = 2  # WTD_UI_NONE
    wd.fdwRevocationChecks = 0  # WTD_REVOKE_NONE (offline)
    wd.dwUnionChoice = 1  # WTD_CHOICE_FILE
    wd.pFile = ctypes.pointer(fi)
    wd.dwStateAction = 0  # WTD_STATEACTION_IGNORE
    wd.dwProvFlags = 0x00000010  # WTD_CACHE_ONLY_URL_RETRIEVAL

    code = ctypes.windll.wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wd)) & 0xFFFFFFFF
    if code == 0:
        return "Signed"
    if code == 0x80096010:  # TRUST_E_BAD_DIGEST
        return "Tampered"
    if code in {0x800B0109, 0x800B0101, 0x800B010A, 0x800B010B}:
        return "Untrusted"
    return "Unsigned"


def verify_file_signature(file_path: str | None, cache: dict[str, str] | None = None) -> str:
    """Verify binary code signature offline: Signed, Unsigned, Tampered, Untrusted, Missing, or Unchecked."""
    if not file_path:
        return "Unchecked"
    norm = os.path.expandvars(file_path).strip()
    key = norm.lower()
    if cache is not None and key in cache:
        return cache[key]

    try:
        exists = Path(norm).is_file()
    except OSError:
        exists = False

    if not exists:
        status = "Missing"
    elif os.name == "nt":
        if is_windows_system_path(norm):
            status = "Signed"
        else:
            try:
                status = _winverifytrust_offline(norm)
                if status == "Unsigned" and _has_appx_package_signature(norm):
                    status = "Package-Signed"
            except Exception:
                status = "Unchecked"
    elif sys.platform == "darwin":
        if which("codesign"):
            res = run_cmd(["codesign", "-v", norm], timeout=5)
            out = (res.stdout + " " + res.stderr).lower()
            if res.returncode == 0:
                status = "Signed"
            elif "not signed" in out:
                status = "Unsigned"
            elif "invalid" in out or "modified" in out:
                status = "Tampered"
            else:
                status = "Untrusted"
        else:
            status = "Unchecked"
    else:
        status = "Unchecked"

    if cache is not None:
        cache[key] = status
    return status


def parse_systemd_exec_start(unit_text: str) -> str | None:
    """Extract the target executable path from the first active ExecStart= line of a systemd unit."""
    for line in unit_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if re.match(r"^ExecStart\s*=", stripped, re.IGNORECASE):
            val = stripped.split("=", 1)[1].strip()
            if not val:
                continue
            val = re.sub(r"^[-@+!]+", "", val).strip()
            exe = extract_executable_path(val)
            if exe:
                return exe
    return None


def extract_plist_program(plist_bytes: bytes) -> tuple[str | None, str | None]:
    """Extract (program_path, dyld_insert_libraries) from macOS LaunchDaemon/Agent plist bytes."""
    try:
        data = plistlib.loads(plist_bytes)
    except (plistlib.InvalidFileException, ValueError, TypeError):
        return None, None
    if not isinstance(data, dict):
        return None, None

    prog: str | None = None
    raw_prog = data.get("Program")
    if isinstance(raw_prog, str) and raw_prog.strip():
        prog = raw_prog.strip()
    else:
        pargs = data.get("ProgramArguments")
        if isinstance(pargs, list) and pargs and isinstance(pargs[0], str) and pargs[0].strip():
            prog = pargs[0].strip()

    dyld_insert: str | None = None
    env = data.get("EnvironmentVariables")
    if isinstance(env, dict):
        raw_dyld = env.get("DYLD_INSERT_LIBRARIES")
        if isinstance(raw_dyld, str) and raw_dyld.strip():
            dyld_insert = raw_dyld.strip()

    return prog, dyld_insert


def verify_linux_binary_origin(file_path: str | None, cache: dict[str, str] | None = None) -> str:
    """Verify Linux binary permissions and distro package ownership: Package-Managed, Unmanaged, World-Writable, Missing, or Unchecked."""
    if not file_path:
        return "Unchecked"
    norm = os.path.expandvars(file_path).strip()
    if not norm.startswith("/"):
        return "Unchecked"
    if cache is not None and norm in cache:
        return cache[norm]

    p = Path(norm)
    try:
        st = p.stat()
        if not p.is_file():
            status = "Missing"
        elif stat.S_IMODE(st.st_mode) & 0o002:
            status = "World-Writable"
        else:
            candidates = [norm]
            if norm.startswith(("/bin/", "/sbin/")):
                candidates.append("/usr" + norm)
            elif norm.startswith(("/usr/bin/", "/usr/sbin/")):
                candidates.append(norm[4:])

            if which("dpkg-query"):
                status = "Unmanaged"
                for cand in candidates:
                    res = run_cmd(["dpkg-query", "-S", cand], timeout=4)
                    if res.returncode == 0 and res.stdout.strip():
                        status = "Package-Managed"
                        break
            elif which("rpm"):
                status = "Unmanaged"
                for cand in candidates:
                    res = run_cmd(["rpm", "-qf", cand], timeout=4)
                    if res.returncode == 0 and res.stdout.strip():
                        status = "Package-Managed"
                        break
            elif which("apk"):
                status = "Unmanaged"
                for cand in candidates:
                    res = run_cmd(["apk", "info", "-W", cand], timeout=4)
                    if res.returncode == 0 and res.stdout.strip():
                        status = "Package-Managed"
                        break
            else:
                status = "Unchecked"
    except OSError:
        status = "Missing"

    if cache is not None:
        cache[norm] = status
    return status


def enumerate_windows_processes() -> list[dict]:
    """Enumerate running Windows processes and full executable paths via Win32 Toolhelp32 API."""
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32 = ctypes.windll.kernel32
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []

    procs: list[dict] = []
    pe = _PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    try:
        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                pid = int(pe.th32ProcessID)
                name = str(pe.szExeFile)
                img_path = ""
                if pid > 4:
                    h_proc = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                    if h_proc:
                        try:
                            buf = ctypes.create_unicode_buffer(1024)
                            sz = wintypes.DWORD(1024)
                            if k32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(sz)):
                                img_path = buf.value
                        finally:
                            k32.CloseHandle(h_proc)
                procs.append({"pid": pid, "name": name, "path": img_path})
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        k32.CloseHandle(snap)
    return procs
