"""End-to-end tests: Python core -> dbghost.exe -> DbgEng -> testapp.exe."""

import json
import os
import subprocess
import sys
import time

import pytest

from awdbg.host import HostClient, HostError

pytestmark = pytest.mark.integration


def test_breakpoint_step_inspect(core, app_cmd):
    r = core.launch(app_cmd("loop", "3"), console="hidden")
    assert r["state"] == "break"
    assert r["stop"]["reason"] == "initial_breakpoint"

    bp = core.call(None, "bp_set", {"location": "testapp!compute"})["breakpoint"]
    assert bp["line"] == 21 and bp["file"].endswith("testapp.cpp")

    r = core.call(None, "go", {"timeout_ms": 15000})
    assert r["stop"]["reason"] == "breakpoint"
    assert r["stop"]["breakpoint_hits"] == 1
    assert "prolog" in r["hint"]  # stopped on the first instruction of the function

    r = core.call(None, "step", {"timeout_ms": 5000})
    assert r["stop"]["reason"] == "step_complete"
    assert r["location"]["line"] == 22

    locs = {v["name"]: v for v in core.call(None, "locals")["locals"]}
    assert locs["i"]["value"] == "0n0"
    assert locs["p"]["type"] == "struct Point *"

    frames = core.call(None, "stack")["frames"]
    assert frames[0]["function"] == "testapp!compute"
    assert frames[1]["function"] == "testapp!main" and isinstance(frames[1]["line"], int)

    regs = core.call(None, "registers", {"names": ["rip", "rsp"]})
    assert set(regs["registers"]) >= {"rip", "rsp"}

    ev = core.call(None, "evaluate", {"expression": "0n6*7"})
    assert ev["decimal"] == "42"

    dis = core.call(None, "disassemble", {"count": 4})
    assert len(dis["instructions"]) == 4

    mem = core.call(None, "read_memory", {"address": "@rsp", "size": 32, "format": "qwords"})
    assert mem["bytes_read"] == 32

    mods = core.call(None, "modules", {"filter": "testapp"})["modules"]
    assert mods and mods[0]["symbols"] == "pdb"

    core.call(None, "bp_remove", {"id": "all"})
    r = core.call(None, "go", {"timeout_ms": 15000})
    assert r["stop"]["reason"] == "exit_process"
    assert r["stop"]["exit_code"] == 56  # 30 + 12 + 14
    r = core.call(None, "go", {"timeout_ms": 15000})
    assert r["state"] == "exited"


def test_conditional_breakpoint(core, app_cmd):
    core.launch(app_cmd("wait"), console="hidden", stop_at="testapp!main")
    bp = core.call(None, "bp_set", {"location": "`testapp.cpp:34`",
                                    "condition": "dwo(testapp!g_counter) > 0n5"})["breakpoint"]
    assert bp["line"] == 34
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "breakpoint"
    assert int(core.call(None, "evaluate", {"expression": "dwo(testapp!g_counter)"})["decimal"]) == 6


def test_mid_instruction_breakpoint_is_disabled(core, app_cmd):
    core.launch(app_cmd("wait"), console="hidden", stop_at="testapp!main")
    r = core.call(None, "bp_set", {"location": "testapp!worker_loop+0x10"})
    if r["breakpoint"]["enabled"]:
        pytest.skip("offset happens to be an instruction boundary in this build")
    assert "warning" in r


def test_data_breakpoint(core, app_cmd):
    core.launch(app_cmd("wait"), console="hidden", stop_at="testapp!main")
    bp = core.call(None, "bp_set", {"location": "testapp!g_counter", "kind": "write", "size": 4})["breakpoint"]
    assert bp["kind"] == "write"
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "breakpoint"
    assert r["location"]["function"] == "testapp!worker_loop"


def test_crash_first_and_second_chance(core, app_cmd):
    r = core.launch(app_cmd("crash"), console="hidden", stop_at="none")
    if r["state"] == "running":
        r = core.call(None, "wait", {"timeout_ms": 20000})
    ex = r["stop"]["exception"]
    assert r["stop"]["reason"] == "exception"
    assert ex["name"] == "ACCESS_VIOLATION" and ex["first_chance"] is True
    assert ex["access"] == "write" and int(ex["target_address"], 16) == 0
    assert r["location"]["line"] == 28

    a = core.call(None, "exec", {"command": "!analyze -v"}, grep="FAILURE_BUCKET_ID")
    assert "NULL_POINTER_WRITE" in a["output"]

    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["exception"]["first_chance"] is False
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exit_process"
    assert r["stop"]["exit_code"] == 0xC0000005


def test_cpp_throw_and_debugbreak(core, app_cmd):
    r = core.launch(app_cmd("throw"), console="hidden", stop_at="none")
    if r["state"] == "running":
        r = core.call(None, "wait", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exception"
    assert r["stop"]["exception"]["code"] == "0xe06d7363"
    core.end()

    r = core.launch(app_cmd("debugbreak"), console="hidden", stop_at="none")
    if r["state"] == "running":
        r = core.call(None, "wait", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "breakpoint_instruction"


def test_running_target_break_and_status(core, app_cmd):
    core.launch(app_cmd("wait"), console="hidden")
    r = core.call(None, "go", {"timeout_ms": 500})
    assert r["state"] == "running"
    st = core.call(None, "status")
    assert st["state"] == "running" and st["running_ms"] >= 0
    with pytest.raises(HostError) as e:
        core.call(None, "stack")
    assert e.value.code == "target_running"
    assert core.call(None, "wait", {"timeout_ms": 200})["state"] == "running"
    r = core.call(None, "break")
    assert r["stop"]["reason"] == "interrupt"
    names = [t["symbol"] for t in core.call(None, "threads")["threads"]]
    assert any("NtDelayExecution" in n or "Sleep" in n for n in names)


def test_exec_timeout_interrupts_command(core, app_cmd):
    core.launch(app_cmd("wait"), console="hidden")
    t0 = time.time()
    # An endless script loop; it polls for interrupts (unlike e.g. .sleep, which runs to the end).
    r = core.call(None, "exec", {"command": ".while (1) { r $t0 = @$t0 + 1 }", "timeout_ms": 500})
    assert time.time() - t0 < 10
    assert r["timed_out"] is True and "interrupted" in r["hint"]
    assert r["state"] == "break"
    assert core.call(None, "evaluate", {"expression": "1+1"})["decimal"] == "2"


def test_attach_detach_and_host_crash_survival(core, waiting_app):
    r = core.attach(pid=waiting_app.pid)
    assert r["stop"]["reason"] == "attach_breakpoint"
    assert any(f["function"] == "testapp!worker_loop"
               for f in core.call(None, "stack", {"thread": 0})["frames"])
    core.end()
    time.sleep(0.5)
    assert waiting_app.poll() is None, "detach must leave the process running"

    # Kill the host while attached: the process must survive (kill-on-exit off for attach).
    h = HostClient()
    h.call("attach", {"pid": waiting_app.pid})
    h.call("go", {"timeout_ms": 200})
    h.kill()
    time.sleep(1.0)
    assert waiting_app.poll() is None, "killing dbghost must not kill an attached process"


def test_noninvasive_attach(core, waiting_app):
    r = core.attach(pid=waiting_app.pid, noninvasive=True)
    assert r["stop"]["reason"] == "attached_noninvasive"
    with pytest.raises(HostError) as e:
        core.call(None, "go")
    assert e.value.code == "noninvasive"
    core.end()
    time.sleep(0.5)
    assert waiting_app.poll() is None


def test_sessions_and_errors(core, app_cmd):
    with pytest.raises(HostError) as e:
        core.call(None, "status")
    assert e.value.code == "no_session"
    a = core.launch(app_cmd("wait"), console="hidden")
    b = core.launch(app_cmd("wait"), console="hidden")
    with pytest.raises(HostError) as e:
        core.call(None, "status")
    assert e.value.code == "ambiguous_session"
    assert core.call(a["session"], "status")["state"] == "break"
    with pytest.raises(HostError) as e:
        core.call(b["session"], "evaluate", {"expression": "no_such_symbol_xyz"})
    assert e.value.code == "bad_expression"
    assert len(core.list_sessions()["sessions"]) == 2
    core.end(a["session"])
    core.end(b["session"])


def test_list_processes(core):
    r = core.list_processes("dbghost")
    assert any(p.get("note") == "this debugger host" for p in r["processes"])


@pytest.fixture
def awdbg(monkeypatch):
    """Runs one CLI command, a process of its own, against a daemon private to the test."""
    monkeypatch.setenv("AGENTIC_WINDBG_PIPE", f"agentic-windbg-test-{os.getpid()}")
    env = {**os.environ, "PYTHONPATH": str(os.path.join(os.path.dirname(__file__), ".."))}

    def run(*args):
        out = subprocess.run([sys.executable, "-m", "awdbg", "--compact", *args],
                             capture_output=True, env=env, timeout=120)
        return json.loads(out.stdout)

    yield run
    run("daemon", "stop")


def test_abandoned_cli_session_expires_in_the_daemon(awdbg, app_cmd):
    awdbg("launch", "--hidden", app_cmd())  # persistent, as every CLI session is by default
    r = awdbg("launch", "--hidden", "--expire-after", "2", app_cmd())
    assert r["expiry"]["after_s"] == 2
    deadline = time.time() + 20
    while len((r := awdbg("sessions"))["sessions"]) > 1 and time.time() < deadline:
        time.sleep(0.5)
    assert [s["session"] for s in r["sessions"]] == ["s1"] and "expiry" not in r["sessions"][0]
    closed = r["recently_closed"][0]
    assert closed["session"] == "s2" and closed["reason"] == "expired"
    assert awdbg("status")["state"] == "break"  # the other session is untouched


def test_cli_through_daemon(awdbg, app_cmd):
    exe = app_cmd()
    r = awdbg("launch", "--hidden", "--stop-at", "testapp!compute", exe, "loop", "2")
    assert r["stop"]["reason"] == "breakpoint", r
    assert awdbg("stack")["frames"][0]["function"] == "testapp!compute"
    everything = awdbg("x", "k")
    assert "testapp!main" in everything["output"] and "shaping" not in everything
    r = awdbg("x", "--grep", "compute", "k")
    lines, grep = r["output"].splitlines(), r["shaping"]["output"]["grep"]
    assert lines and all("compute" in ln for ln in lines)
    assert grep["matched_lines"] == len(lines) < grep["total_lines"]
    r = awdbg("x", "--grep", "no_such_text", "k")
    assert r["output"] == "" and r["shaping"]["output"]["grep"]["matched_lines"] == 0
    assert awdbg("end")["ended"] is True


def test_step_out_reports_step_complete(core, app_cmd):
    core.launch(app_cmd("loop", "1"), console="hidden")
    core.call(None, "bp_set", {"location": "testapp!compute"})
    assert core.call(None, "go", {"timeout_ms": 20000})["stop"]["reason"] == "breakpoint"
    r = core.call(None, "step", {"kind": "out", "timeout_ms": 20000})
    assert r["stop"]["reason"] == "step_complete"
    assert "breakpoint_id" not in r["stop"]
