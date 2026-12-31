"""Ending sessions: what is reported about the debugger and the target, and abandoned sessions."""

import json
import os
import subprocess
import threading
import time

import pytest

from awdbg import core as core_mod
from awdbg.core import Core
from awdbg.daemon import Daemon
from awdbg.host import HostClient, HostError
from awdbg.winutil import ProcessWatch
from conftest import HOST, HOST32, TESTAPP, TESTAPP32

ENDED = {"shutdown": True, "requested_action": "auto", "effective_action": "terminate",
         "debugger": {"outcome": "ended"}, "target": {"pid": 1, "outcome": "exited", "exit_code": 0}}


class FakeHost:
    """In place of HostClient: answers from a script and counts what it is asked."""

    report = ENDED

    def __init__(self, *args, **kwargs):
        self.arch, self.alive, self.dead_reason = "x64", True, None
        self.calls, self.closes = [], []
        self.gate = None

    def call(self, method, params=None, timeout=None):
        self.calls.append(method)
        if self.gate and method == "wait":
            self.gate.wait(10)
        return {}, "break"

    def close(self, action="auto", timeout=20.0):
        self.closes.append(action)
        self.alive = False
        return dict(self.report)


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def fake_core(monkeypatch, clock):
    monkeypatch.setattr(core_mod, "HostClient", FakeHost)
    return Core(host_exe="fake", clock=clock, sweep_interval_s=0)


def transcript(result_or_log_dir):
    with open(f"{result_or_log_dir}\\transcript.jsonl", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


# --- without a debugger -------------------------------------------------------------------


@pytest.mark.parametrize("report, verified, warns", [
    (ENDED, True, False),
    ({**ENDED, "effective_action": "detach", "target": {"outcome": "running"}}, True, False),
    ({**ENDED, "effective_action": "detach", "target": {"outcome": "exited"}}, False, False),
    ({**ENDED, "target": {"outcome": "running"}}, False, False),
    ({**ENDED, "effective_action": "none", "debugger": {"outcome": "no_target"}, "target": {"outcome": "exited"}},
     True, False),
    ({**ENDED, "debugger": {"outcome": "failed", "hr": "0x80004005"}, "target": {"outcome": "running"}}, False, True),
    ({"debugger": {"outcome": "timeout", "error": {"message": "no reply"}}}, False, True),
    ({"debugger": {"outcome": "host_died", "error": {"message": "gone"}}}, False, True),
    ({"shutdown": True, "debugger": {"outcome": "unknown"}}, False, True),  # a dbghost without the report
])
def test_end_never_claims_more_than_it_saw(fake_core, monkeypatch, report, verified, warns):
    monkeypatch.setattr(FakeHost, "report", report)
    r0 = fake_core.launch("app.exe")
    r = fake_core.end()
    assert r["ended"] is True and r["action"] == "auto"  # the fields older clients read
    assert r["verified"] is verified and ("warning" in r) is warns
    assert r["effective_action"] and r["target"]["outcome"]
    last = transcript(r0["log_dir"])[-1]
    assert last["method"] == "end" and last["result"]["verified"] is verified


def test_bad_end_action_reaches_no_engine(fake_core):
    fake_core.launch("app.exe")
    host = fake_core.sessions["s1"].host
    with pytest.raises(HostError) as e:
        fake_core.end(action="explode")
    assert e.value.code == "bad_params" and host.closes == [] and "s1" in fake_core.sessions
    for kwargs in (dict(expire_after_s=0), dict(expire_after_s=5, expire_action="explode")):
        with pytest.raises(HostError) as e:
            fake_core.launch("app.exe", **kwargs)
        assert e.value.code == "bad_params"


def test_expiry_takes_only_the_idle_opted_in_session(fake_core, clock):
    r = fake_core.launch("a.exe", expire_after_s=60, expire_action="detach")
    assert r["expiry"] == {"after_s": 60, "action": "detach", "expires_in_s": 60}
    fake_core.launch("b.exe")  # persistent
    host = fake_core.sessions["s1"].host

    clock.now += 50
    fake_core.call("s1", "status")  # renews
    clock.now += 50
    assert fake_core.sweep() == []
    listed = {s["session"]: s for s in fake_core.list_sessions()["sessions"]}
    assert listed["s1"]["expiry"]["expires_in_s"] == 10 and "expiry" not in listed["s2"]  # listing does not renew
    clock.now += 10
    (record,) = fake_core.sweep()
    assert record["session"] == "s1" and record["reason"] == "expired" and host.closes == ["detach"]
    clock.now += 1e6
    assert fake_core.sweep() == []
    r = fake_core.list_sessions()
    assert [s["session"] for s in r["sessions"]] == ["s2"]
    assert r["recently_closed"][0]["cleanup"]["ended"] is True
    with pytest.raises(HostError, match="expired"):
        fake_core.call("s1", "status")
    fake_core.call("s2", "status")


def test_active_request_is_protected_from_expiry(fake_core, clock):
    fake_core.launch("a.exe", expire_after_s=10)
    host = fake_core.sessions["s1"].host
    host.gate = threading.Event()
    t = threading.Thread(target=fake_core.call, args=("s1", "wait"))
    t.start()
    while "wait" not in host.calls:
        time.sleep(0.01)
    clock.now += 100
    assert fake_core.sweep() == []
    host.gate.set()
    t.join()
    assert fake_core.sweep() == []  # the request that just finished counts as activity
    clock.now += 10
    assert len(fake_core.sweep()) == 1


def test_expiry_and_manual_close_at_once_close_once(fake_core, clock):
    for i in range(1, 51):
        fake_core.launch("a.exe", expire_after_s=1)
        host = fake_core.sessions[f"s{i}"].host
        clock.now += 1
        barrier, errors = threading.Barrier(2), []

        def manual():
            barrier.wait()
            try:
                fake_core.end(f"s{i}")
            except HostError as e:
                errors.append(e.code)

        t = threading.Thread(target=manual)
        t.start()
        barrier.wait()
        swept = fake_core.sweep()
        t.join()
        assert len(host.closes) == 1 and len(swept) + (not errors) == 1
        assert errors in ([], ["no_session"])


def test_dead_host_is_reaped(fake_core):
    fake_core.launch("a.exe")
    fake_core.launch("b.exe")
    fake_core.sessions["s1"].host.alive = False
    r = fake_core.list_sessions()
    assert [s["session"] for s in r["sessions"]] == ["s2"]
    assert r["recently_closed"][0]["session"] == "s1" and r["recently_closed"][0]["reason"] == "host_died"
    fake_core.sessions["s2"].host.alive = False
    with pytest.raises(HostError) as e:
        fake_core.call(None, "status")
    assert e.value.code == "host_died" and fake_core.sessions == {}


# --- with real processes ---------------------------------------------------------------------

real = pytest.mark.integration
both = pytest.mark.parametrize("app, arch", [
    (TESTAPP, "x64"), pytest.param(TESTAPP32, "x86", marks=pytest.mark.x86)], ids=["x64", "x86"])


def _launch(core, app, *args, **kwargs):
    return core.launch(subprocess.list2cmdline([str(app), *args]), console="hidden", **kwargs)


@pytest.fixture
def waiting(app, arch):
    p = subprocess.Popen([str(app), "wait"], stdout=subprocess.PIPE, creationflags=0x08000000)
    p.stdout.readline()  # it is running
    yield p
    p.kill()
    p.wait(timeout=10)


def counts(pid, exe_host):
    """True if testapp's worker loop is advancing, seen by a separate read-only attach."""
    h = HostClient(exe_host)
    try:
        values = []
        for _ in range(2):
            h.call("attach", {"pid": pid})
            values.append(h.call("evaluate", {"expression": "dwo(testapp!g_counter)"})[0]["decimal"])
            h.call("detach")
            time.sleep(0.5)
        return int(values[1]) > int(values[0])
    finally:
        h.close()


@real
@both
def test_terminate_is_verified_by_the_process(core, app, arch):
    r = _launch(core, app, "wait")
    watch = ProcessWatch(r["target"]["pid"])
    assert watch.outcome()["outcome"] == "running"
    r = core.end()
    assert r["requested_action"] == "auto" and r["effective_action"] == "terminate"
    assert r["debugger"] == {"outcome": "ended"} and r["host"] == {"outcome": "exited", "exit_code": 0}
    assert r["target"]["outcome"] == "exited" and r["verified"] is True and "warning" not in r
    assert watch.outcome()["outcome"] == "exited"
    with pytest.raises(HostError) as e:
        core.end()
    assert e.value.code == "no_session"


@real
@both
def test_terminate_while_running(core, app, arch):
    _launch(core, app, "wait")
    core.call(None, "go", {"timeout_ms": 200})
    assert core.end()["verified"] is True


@real
@both
def test_normal_exit_keeps_the_exit_code(core, app, arch):
    _launch(core, app, "loop", "3")
    assert core.call(None, "go", {"timeout_ms": 20000})["stop"]["reason"] == "exit_process"
    core.call(None, "go", {"timeout_ms": 20000})
    r = core.end()
    assert r["effective_action"] == "none" and r["debugger"]["outcome"] == "no_target"
    assert r["target"] == {"outcome": "exited", "exit_code": 56} and r["verified"] is True


@real
@both
def test_detach_leaves_the_process_working(core, app, arch, waiting):
    core.attach(pid=waiting.pid)
    r = core.end()
    assert r["effective_action"] == "detach" and r["target"] == {"pid": waiting.pid, "outcome": "running"}
    assert r["verified"] is True and waiting.poll() is None
    assert counts(waiting.pid, HOST if arch == "x64" else HOST32)


@real
@both
def test_explicit_terminate_of_an_attached_process(core, app, arch, waiting):
    core.attach(pid=waiting.pid)
    r = core.end(action="terminate")
    assert r["verified"] is True and waiting.wait(timeout=5) is not None


@real
@both
def test_dead_host_reports_what_became_of_the_target(core, app, arch, waiting):
    core.attach(pid=waiting.pid)
    _launch(core, app, "wait")
    for sid, outcome in (("s1", "running"), ("s2", "exited")):  # attached: let go; launched: ends with its debugger
        host = core.sessions[sid].host
        host.proc.kill()
        host.proc.wait()
        r = core.end(sid)
        assert r["debugger"]["outcome"] == "host_died" and "warning" in r
        assert r["target"]["outcome"] == outcome and r["verified"] is True


@real
def test_host_client_close(app_cmd):
    h = HostClient()
    h.call("launch", {"command_line": app_cmd("wait"), "console": "hidden"})
    with pytest.raises(HostError):
        h.close("explode")
    # The host itself refuses too, without disturbing the session.
    h.call("go", {"timeout_ms": 100})
    with pytest.raises(HostError) as e:
        h.call("shutdown", {"action": "explode"})
    assert e.value.code == "bad_params" and h.call("status")[1] == "running"
    first = h.close()
    assert first["target"]["outcome"] == "exited" and h.close("detach") is first  # asked only once


@real
def test_close_timeout_is_reported(core, app_cmd, monkeypatch):
    _launch(core, TESTAPP, "wait")
    host = core.sessions["s1"].host
    call = host.call
    # The engine is busy with a command that ignores the interrupt.
    t = threading.Thread(target=lambda: pytest.raises(HostError, call, "exec", {"command": ".sleep 0n8000"}))
    t.start()
    time.sleep(0.5)
    monkeypatch.setattr(host, "call", lambda m, p=None, timeout=None: call(m, p, timeout=1))
    r = core.end()
    t.join()
    assert r["debugger"]["outcome"] == "timeout" and r["host"]["outcome"] == "killed" and "warning" in r
    assert r["target"]["outcome"] == "exited"  # launched: it goes with its debugger


@real
@both
def test_expired_sessions_resume_or_end_their_targets(app, arch, waiting, clock):
    d = Daemon()
    c = d.core = Core(clock=clock, sweep_interval_s=0)
    try:
        c.attach(pid=waiting.pid, expire_after_s=30)  # paused at the attach breakpoint, then abandoned
        launched = _launch(c, app, "wait", expire_after_s=30)
        _launch(c, app, "wait")
        watch = ProcessWatch(launched["target"]["pid"])
        clock.now += 31
        assert [r["session"] for r in c.sweep()] == ["s1", "s2"]
        assert all(r["cleanup"]["verified"] for r in c.recently_closed)
        assert watch.outcome()["outcome"] == "exited" and waiting.poll() is None
        assert counts(waiting.pid, HOST if arch == "x64" else HOST32)
        assert c.call(None, "status")["state"] == "break"  # the other session still works
        assert d.dispatch("ping", {})["sessions"] == ["s3"]
        c.end()
        assert not c.sessions and not d.active  # so the daemon may go idle
    finally:
        c.shutdown()


@real
def test_sweeper_runs_by_itself(app_cmd):
    c = Core(sweep_interval_s=0.1)
    try:
        c.launch(app_cmd("wait"), console="hidden", expire_after_s=0.5)
        deadline = time.time() + 10
        while c.sessions and time.time() < deadline:
            time.sleep(0.05)
        while not isinstance(c.recently_closed[0]["cleanup"], dict) and time.time() < deadline:
            time.sleep(0.05)
        assert c.recently_closed[0]["cleanup"]["verified"] is True
    finally:
        c.shutdown()


# --- environment overrides -------------------------------------------------------------------


@real
@pytest.mark.parametrize("folder, arch", [
    ("System32", "x64"), pytest.param("SysWOW64", "x86", marks=pytest.mark.x86)], ids=["x64", "x86"])
def test_launch_with_environment(core, monkeypatch, folder, arch):
    monkeypatch.setenv("AW_KEPT", "kept")  # inherited by dbghost and then by the target
    monkeypatch.setenv("AW_CHANGED", "old")
    monkeypatch.setenv("AW_REMOVED", "old")
    cmd = f"{os.environ['SystemRoot']}\\{folder}\\cmd.exe"
    check = 'if "%AW_NEW%/%AW_CHANGED%/%AW_KEPT%"=="Привет = 1/new/kept" if not defined AW_REMOVED exit 7'
    r = core.launch(f'"{cmd}" /d /c {check}', console="hidden",
                    env={"AW_NEW": "Привет = 1", "aw_changed": "new", "AW_REMOVED": None})
    assert r["debugger_arch"] == arch
    r = core.call(None, "go", {"timeout_ms": 20000})
    assert r["stop"]["reason"] == "exit_process" and r["stop"]["exit_code"] == 7
    core.end()
    # The overrides belong to that launch only.
    r = core.launch(f'"{cmd}" /d /c if not defined AW_NEW if "%AW_CHANGED%"=="old" exit 8', console="hidden")
    assert core.call(None, "go", {"timeout_ms": 20000})["stop"]["exit_code"] == 8
