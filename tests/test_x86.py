"""32-bit targets: the core must pick the x86 dbghost automatically and debug them natively."""

import os
import time

import pytest

from awdbg import winutil
from awdbg.host import HostClient, HostError

pytestmark = [pytest.mark.integration, pytest.mark.x86]


def test_arch_detection(app32_cmd, app_cmd, waiting_app32):
    from conftest import TESTAPP, TESTAPP32

    assert winutil.exe_arch(TESTAPP32) == "x86"
    assert winutil.exe_arch(TESTAPP) == "x64"
    assert winutil.process_arch(waiting_app32.pid) == "x86"
    assert winutil.process_arch(os.getpid()) in ("x64", "arm64")


def test_launch_32bit_uses_x86_host(core, app32_cmd):
    r = core.launch(app32_cmd("loop", "3"), console="hidden")
    assert r["debugger_arch"] == "x86"
    assert r["target"]["arch"] == "x86"
    assert "note" not in r["target"]
    assert r["stop"]["reason"] == "initial_breakpoint"

    bp = core.call(None, "bp_set", {"location": "testapp!compute"})["breakpoint"]
    assert bp["line"] == 21
    r = core.call(None, "go", {"timeout_ms": 15000})
    assert r["stop"]["reason"] == "breakpoint"
    assert "[esp]" in r["hint"]

    r = core.call(None, "step")
    assert r["location"]["line"] == 22
    locs = {v["name"]: v for v in core.call(None, "locals")["locals"]}
    assert locs["i"]["value"] == "0n0" and locs["p"]["type"] == "struct Point *"

    frames = core.call(None, "stack")["frames"]
    assert [f["function"] for f in frames[:2]] == ["testapp!compute", "testapp!main"]
    assert isinstance(frames[1]["line"], int) and frames[1]["line"] > 0

    regs = core.call(None, "registers")["registers"]
    assert "eip" in regs and "esp" in regs and "rip" not in regs
    ptrs = core.call(None, "read_memory", {"address": "@esp", "size": 16, "format": "pointers"})
    assert ptrs["bytes_read"] == 16

    core.call(None, "bp_remove", {"id": "all"})
    r = core.call(None, "go", {"timeout_ms": 15000})
    assert r["stop"]["reason"] == "exit_process" and r["stop"]["exit_code"] == 56


def test_crash_32bit(core, app32_cmd):
    r = core.launch(app32_cmd("crash"), console="hidden", stop_at="none")
    if r["state"] == "running":
        r = core.call(None, "wait", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exception"
    assert r["stop"]["exception"]["access"] == "write"
    assert r["location"]["function"] == "testapp!crash" and r["location"]["line"] == 28
    frames = core.call(None, "stack")["frames"]
    assert frames[1]["function"] == "testapp!main"


def test_attach_32bit_by_name_and_host_kill(core, waiting_app32, monkeypatch):
    # By name: the core resolves the pid, sees a 32-bit process and picks the x86 host.
    others = [p for p in winutil.pids_by_name("testapp.exe") if p != waiting_app32.pid]
    if others:
        pytest.skip("another testapp.exe is running; attach by name would be ambiguous")
    r = core.attach(name="testapp.exe")
    assert r["debugger_arch"] == "x86" and r["target"]["pid"] == waiting_app32.pid
    frames = core.call(None, "stack", {"thread": 0})["frames"]
    assert any(f["function"] == "testapp!worker_loop" for f in frames)
    core.end()
    time.sleep(0.5)
    assert waiting_app32.poll() is None

    # The kill-on-close fix must also work from the 32-bit host.
    h = HostClient(arch="x86")
    h.call("attach", {"pid": waiting_app32.pid})
    h.call("go", {"timeout_ms": 200})
    h.kill()
    time.sleep(1.0)
    assert waiting_app32.poll() is None, "killing the x86 dbghost must not kill the attached process"


def test_attach_by_name_errors(core):
    with pytest.raises(HostError) as e:
        core.attach(name="no_such_process_xyz.exe")
    assert e.value.code == "not_found"


def test_falls_back_to_64bit_host_when_x86_missing(core, app32_cmd, monkeypatch, tmp_path):
    import awdbg.core as core_mod

    real = core_mod.find_host_exe

    def no_x86(arch=None):
        if arch == "x86":
            raise HostError("host_not_found", "no x86 dbghost.exe found")
        return real(arch)

    monkeypatch.setattr(core_mod, "find_host_exe", no_x86)
    r = core.launch(app32_cmd("loop", "1"), console="hidden")
    assert r["debugger_arch"] == "x64"
    assert any("WOW64" in w for w in r["warnings"])
    assert r["target"]["arch"] == "x86" and "effmach" in r["target"]["note"]


def test_resolve_program_app_paths_and_search():
    path, how = winutil.resolve_program("cmd /c echo hi")
    assert how == "search" and path.lower().endswith(r"system32\cmd.exe")
    prog, rest = winutil.split_program('"C:\\Program Files\\x y\\a.exe" -n 1')
    assert prog == "C:\\Program Files\\x y\\a.exe" and rest == " -n 1"
    path, how = winutil.resolve_program("no_such_program_xyz --flag")
    assert path is None and how == "not_found"


def test_ambiguous_symbol_resolves_to_export(core, app32_cmd):
    # 32-bit kernelbase has identical-code-folded stubs that share names with real APIs;
    # the engine's first match for RegOpenKeyExW is such a stub.
    core.launch(app32_cmd("loop", "1"), console="hidden")
    r = core.call(None, "bp_set", {"location": "KERNELBASE!RegOpenKeyExW"})
    res = r.get("resolution", {})
    assert res.get("resolution") == "export"
    assert len(res.get("candidates", [])) >= 2
    # The real function is the one with the decorated stdcall name; the stub has none.
    listing = core.call(None, "exec", {"command": "x KERNELBASE!RegOpenKeyExW*"})["output"].lower()
    real = [ln.split()[0] for ln in listing.splitlines() if "_regopenkeyexw@20" in ln]
    assert real and r["breakpoint"]["address"][2:].rjust(8, "0") == real[0]


def test_break_on_load_and_deferred_binding(core, app32_cmd):
    core.launch(app32_cmd("loadlib", "combase.dll", "version.dll"), console="hidden")
    r = core.call(None, "bp_set", {"location": "combase!CoCreateInstance", "command": "gc"})
    assert r["breakpoint"].get("deferred") is True
    core.call(None, "break_on_load", {"modules": ["combase", "VERSION.dll"]})
    seen = []
    for _ in range(6):
        r = core.call(None, "go", {"timeout_ms": 20000})
        if r["state"] != "break" or r["stop"]["reason"] != "load_module":
            break
        seen.append(r["stop"]["module"].lower())
    assert {"combase", "version"} <= set(seen)
    assert r["stop"]["reason"] == "exit_process" and r["stop"]["exit_code"] == 0
    bp = next(b for b in core.call(None, "bp_list")["breakpoints"] if b["location"] == "combase!CoCreateInstance")
    assert bp["resolution"].startswith("export")


def test_bp_at_own_load_stop_binds_to_export(core, app32_cmd):
    # At a module's own load event its symbols may not resolve; the export table always can.
    core.launch(app32_cmd("loadlib", "version.dll"), console="hidden")
    core.call(None, "break_on_load", {"modules": ["version.dll"]})
    assert core.call(None, "go", {"timeout_ms": 20000})["stop"]["reason"] == "load_module"
    r = core.call(None, "bp_set", {"location": "version!GetFileVersionInfoW"})
    assert r["breakpoint"].get("address") and not r["breakpoint"].get("deferred")
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exit_process"  # resumed: the breakpoint did not wedge the engine


def test_unresolvable_deferred_bp_reports_resume_failed(core, app32_cmd):
    # A typo'd deferred breakpoint makes the engine refuse to run once its module loads.
    # That used to leave the target frozen while the session said "running".
    core.launch(app32_cmd("loadlib", "version.dll"), console="hidden")
    assert core.call(None, "bp_set", {"location": "version!GetFileVersionInfoTypo"})["breakpoint"]["deferred"]
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["state"] == "break" and r["stop"]["reason"] == "resume_failed"
    assert r["stop"]["breakpoint"] == 0 and "bp_remove" in r["hint"]
    core.call(None, "bp_remove", {"id": 0})
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exit_process"


@pytest.mark.desktop
def test_ui_automation_on_32bit_target(core, app32_cmd):
    # UI Automation must work against a 32-bit target through the x86 host.
    core.launch(app32_cmd("gui"), stop_at="none")
    hwnd = None
    for _ in range(80):
        w = core.call(None, "ui_windows", {})
        m = [x for x in w["windows"] if x["class"] == "AgenticTestWindow"]
        if m:
            hwnd = m[0]["hwnd"]
            break
        time.sleep(0.25)
    assert hwnd, "32-bit gui window never appeared"
    core.call(None, "ui_set_value", {"hwnd": hwnd, "control_type": "edit", "text": "x86ui"})
    assert core.call(None, "ui_invoke", {"hwnd": hwnd, "name": "Click Me"})["action"] == "invoke"
    title = None
    for _ in range(30):
        w = core.call(None, "ui_windows", {})
        title = next((x["title"] for x in w["windows"] if x["hwnd"] == hwnd), None)
        if title == "clicked:x86ui":
            break
        time.sleep(0.1)
    assert title == "clicked:x86ui"
