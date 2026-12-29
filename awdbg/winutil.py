"""Windows helpers: target architecture detection and executable resolution."""

from __future__ import annotations

import ctypes
import os
import struct
import winreg
from ctypes import wintypes
from pathlib import Path

_MACHINES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x01C4: "arm"}

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.OpenProcess.restype = wintypes.HANDLE
_k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_k32.CloseHandle.argtypes = (wintypes.HANDLE,)
_k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
_k32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
SYNCHRONIZE = 0x00100000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x2
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


def native_arch() -> str:
    """The OS architecture (what a 64-bit target would be)."""
    try:
        proc, native = wintypes.USHORT(), wintypes.USHORT()
        if _k32.IsWow64Process2(_k32.GetCurrentProcess(), ctypes.byref(proc), ctypes.byref(native)):
            return _MACHINES.get(native.value, "x64")
    except AttributeError:
        pass
    return "x64"


def exe_arch(path: str | Path) -> str | None:
    """Architecture of a PE file from its header, or None if it is not a readable PE image."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        if head[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe : pe + 4] != b"PE\0\0":
            return None
        return _MACHINES.get(struct.unpack_from("<H", head, pe + 4)[0])
    except (OSError, struct.error):
        return None


def process_arch(pid: int) -> str | None:
    """Architecture a running process executes as (x86 for a 32-bit process on 64-bit Windows)."""
    h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        proc, native = wintypes.USHORT(), wintypes.USHORT()
        try:
            if _k32.IsWow64Process2(h, ctypes.byref(proc), ctypes.byref(native)):
                return _MACHINES.get(proc.value or native.value)
        except AttributeError:
            wow = wintypes.BOOL()
            if _k32.IsWow64Process(h, ctypes.byref(wow)):
                return "x86" if wow.value else native_arch()
        return None
    finally:
        _k32.CloseHandle(h)


class ProcessWatch:
    """Observes one process through a handle, so a later process reusing its pid cannot be confused with it."""

    def __init__(self, pid: int):
        self.pid = pid
        self._handle = _k32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)

    def outcome(self, wait_ms: int = 0) -> dict:
        """{"pid", "outcome": "exited" | "running" | "unverified"} plus exit_code once it has exited."""
        out: dict = {"pid": self.pid, "outcome": "unverified"}
        if not self._handle:
            return out
        w = _k32.WaitForSingleObject(self._handle, wait_ms)
        if w == 0:
            out["outcome"] = "exited"
            code = wintypes.DWORD()
            if _k32.GetExitCodeProcess(self._handle, ctypes.byref(code)):
                out["exit_code"] = code.value
        elif w == 0x102:  # WAIT_TIMEOUT
            out["outcome"] = "running"
        return out

    def close(self) -> None:
        if self._handle:
            _k32.CloseHandle(self._handle)
            self._handle = None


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
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def pids_by_name(name: str) -> list[int]:
    """PIDs whose executable name equals name (case-insensitive; '.exe' optional)."""
    want = name.lower()
    if not want.endswith(".exe"):
        want += ".exe"
    snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return []
    out = []
    try:
        e = _PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = _k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            if e.szExeFile.lower() == want:
                out.append(e.th32ProcessID)
            ok = _k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        _k32.CloseHandle(snap)
    return out


def split_program(command_line: str) -> tuple[str, str]:
    """Split a command line into (program, rest) the way CreateProcess reads the first token."""
    s = command_line.lstrip()
    if s.startswith('"'):
        end = s.find('"', 1)
        if end < 0:
            return s[1:], ""
        return s[1:end], s[end + 1 :]
    i = 0
    while i < len(s) and not s[i].isspace():
        i += 1
    return s[:i], s[i:]


def _app_path(name: str) -> str | None:
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}") as k:
                v, _ = winreg.QueryValueEx(k, "")
                v = os.path.expandvars(str(v)).strip('"')
                if os.path.isfile(v):
                    return v
        except OSError:
            continue
    return None


def resolve_program(command_line: str, cwd: str | None = None) -> tuple[str | None, str]:
    """Find the executable a command line starts. Returns (full path or None, how it was found).

    Follows CreateProcess's search (given path, working folder, system folders, PATH), then the
    shell's App Paths registry key, which is how names like excel.exe or winword.exe resolve.
    """
    prog, _ = split_program(command_line)
    if not prog:
        return None, "empty"
    names = [prog] if os.path.splitext(prog)[1] else [prog + ".exe", prog]
    has_dir = os.path.dirname(prog) != ""
    for n in names:
        if has_dir or os.path.isabs(n):
            p = n if os.path.isabs(n) else os.path.join(cwd or os.getcwd(), n)
            if os.path.isfile(p):
                return os.path.abspath(p), "path"
            continue
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        dirs = [cwd or os.getcwd(), os.path.join(windir, "System32"), windir]
        dirs += [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
        for d in dirs:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return os.path.abspath(p), "search"
        ap = _app_path(n)
        if ap:
            return ap, "app_paths"
    return None, "not_found"
