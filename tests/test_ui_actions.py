"""Raw-view search, posted typing, actions, and how UI calls time out, on x64 and x86."""

import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from awdbg.host import HostError
from conftest import HOST, HOST32, TESTAPP, TESTAPP32

pytestmark = [pytest.mark.integration, pytest.mark.desktop]


def wait_for(read, wanted, seconds=5):
    deadline = time.time() + seconds
    while (value := read()) != wanted and time.time() < deadline:
        time.sleep(0.05)
    return value


def error(call, *args, **kwargs):
    with pytest.raises(HostError) as e:
        call(*args, **kwargs)
    return e.value


# --- ui_walk_find -----------------------------------------------------------------------


def test_walk_find_only_looks_by_default_and_acts_when_told(gui):
    r = gui.call("ui_walk_find", name="Click Me")
    assert r["hits"] == 1 and r["matched"]["automation_id"] == "1002" and r["nodes"] > 1
    assert "action" not in r and "truncated" not in r and "depth_limited" not in r
    time.sleep(0.3)
    assert gui.title() == "Agentic Test"  # no side effect

    r = gui.call("ui_walk_find", automation_id="1001", action="set_value", text="walked")
    assert r["action"] == "set_value"
    assert gui.call("ui_walk_find", name="Click Me", action="invoke")["action"] == "invoke"
    assert wait_for(gui.title, "clicked:walked") == "clicked:walked"


def test_walk_find_scope_and_or_matching(gui):
    by_pid = gui.core.call(None, "ui_walk_find", {"pid": gui.pid, "name": "Click Me"})
    by_default = gui.core.call(None, "ui_walk_find", {"name": "Click Me"})
    assert by_pid["matched"]["automation_id"] == by_default["matched"]["automation_id"] == "1002"
    # name OR automation_id: one element matches each
    r = gui.call("ui_walk_find", name="Click Me", automation_id="1001")
    assert r["hits"] == 2


def test_walk_find_duplicates(gui):
    assert gui.call("ui_walk_find", name="Same Label")["hits"] == 2
    assert gui.call("ui_walk_find", name="Same Label", occurrence=1)["matched"]["name"] == "Same Label"
    for bad in (2, -1):
        e = error(gui.call, "ui_walk_find", name="Same Label", occurrence=bad)
        assert e.code == "not_found" and "out of range" in e.message and e.data["hits"] == 2


def test_walk_find_no_match_and_limits(gui):
    e = error(gui.call, "ui_walk_find", name="No Such Thing")
    assert e.code == "not_found" and e.data["hits"] == 0
    assert "truncated" not in e.data and "depth_limited" not in e.data
    everything = e.data["nodes"]

    e = error(gui.call, "ui_walk_find", name="Click Me", max_depth=0)
    assert e.data["nodes"] == 1 and e.data["depth_limited"] is True and "max_depth" in e.message
    e = error(gui.call, "ui_walk_find", name="Click Me", max_nodes=1)
    assert e.data["nodes"] == 1 and e.data["truncated"] is True and "max_nodes" in e.message
    assert gui.call("ui_walk_find", name="Agentic Test", max_nodes=1)["nodes"] == 1  # the window itself

    # A budget that is exactly enough is not a truncated walk; one less is.
    e = error(gui.call, "ui_walk_find", name="No Such Thing", max_nodes=everything)
    assert e.data["nodes"] == everything and "truncated" not in e.data
    e = error(gui.call, "ui_walk_find", name="No Such Thing", max_nodes=everything - 1)
    assert e.data["nodes"] == everything - 1 and e.data["truncated"] is True


def test_walk_find_rejects_bad_requests_before_acting(gui):
    assert error(gui.call, "ui_walk_find").code == "bad_params"
    assert error(gui.call, "ui_walk_find", name="Click Me", action="focus").code == "bad_params"
    assert error(gui.call, "ui_walk_find", name="Click Me", action="explode").code == "bad_params"
    assert error(gui.call, "ui_walk_find", automation_id="1001", action="set_value").code == "bad_params"
    assert error(gui.call, "ui_walk_find", name="Click Me", action="toggle").code == "unsupported"
    assert gui.title() == "Agentic Test"


def test_tree_counts_every_node_once(gui):
    def count(node):
        return 1 + sum(count(c) for c in node.get("children", []))

    full = gui.call("ui_tree")
    n = full["nodes"]
    assert n == count(full["root"]) and "truncated" not in full
    assert "truncated" not in gui.call("ui_tree", max_nodes=n)
    for limit in (1, 2, n - 1):
        t = gui.call("ui_tree", max_nodes=limit)
        assert t["nodes"] == count(t["root"]) == limit and t["truncated"] is True
    t = gui.call("ui_tree", max_depth=0)
    assert t["nodes"] == 1 and t["root"]["children_omitted"] is True and t["depth_limited"] is True
    assert "truncated" not in t


# --- ui_post_chars ------------------------------------------------------------------------


def test_post_chars_unicode_reads_back(gui):
    text = "Grüße Привет 日本 😀"
    r = gui.call("ui_post_chars", automation_id="1001", control_type="edit", text=text)
    assert r["posted"] == len(text.encode("utf-16-le")) // 2 and r["enter"] is False
    assert wait_for(lambda: gui.element("1001").get("value"), text) == text
    # typed at the caret, not replaced
    gui.call("ui_post_chars", automation_id="1001", text="!", enter=True)
    assert wait_for(lambda: gui.element("1001").get("value"), text + "!") == text + "!"


def test_post_chars_errors(gui):
    assert error(gui.call, "ui_post_chars", automation_id="1001").code == "bad_params"
    assert error(gui.call, "ui_post_chars", automation_id="nope", text="x").code == "not_found"
    # a title bar button is an element without a window of its own
    e = error(gui.call, "ui_post_chars", name="Close", control_type="button", text="x")
    assert e.code == "unsupported" and "native window handle" in e.message


def test_post_chars_reports_a_partial_post(gui):
    # The slow edit handles a character every 5+ ms, so the thread's queue (10,000 messages) fills up.
    e = error(gui.call, "ui_post_chars", automation_id="1004", text="x" * 20000)
    assert e.code == "ui_error" and "0x" in e.data["hr"].lower()
    assert e.data["requested"] == 20000 and 0 < e.data["posted"] < 20000


def test_control_that_disappears(gui):
    assert gui.element("1004")["control_type"] == "edit"
    gui.call("ui_invoke", name="Remove")
    assert wait_for(lambda: gui.core.call(None, "ui_tree")["nodes"] > 0, True)
    assert error(gui.call, "ui_post_chars", automation_id="1004", text="x").code == "not_found"
    assert error(gui.call, "ui_invoke", automation_id="1004", action="focus").code == "not_found"


# --- actions ------------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["ui_invoke", "ui_walk_find"])
def test_expand_and_collapse(gui, method):
    combo = {"automation_id": "1003"}
    assert gui.element("1003")["expand_state"] == "collapsed"
    for action, state in (("expand", "expanded"), ("collapse", "collapsed")):
        assert gui.call(method, **combo, action=action)["action"] == action
        assert wait_for(lambda: gui.element("1003")["expand_state"], state) == state


def test_focus_and_action_checks_on_invoke(gui):
    r = gui.call("ui_invoke", automation_id="1001", action="focus")
    assert r["action"] == "focus" and isinstance(r["focused"], bool)
    e = error(gui.call, "ui_invoke", name="Same Label", action="focus")  # a label cannot take the focus
    assert e.code == "unsupported" and "focus" in e.message
    assert error(gui.call, "ui_invoke", automation_id="1001", action="set_value").code == "bad_params"
    assert error(gui.call, "ui_invoke", automation_id="1001", action="none").code == "bad_params"


# --- timeouts and the reader thread -----------------------------------------------------------


def test_timeout_then_busy_then_recovery(gui):
    core = gui.core
    core.call(None, "break")
    t0 = time.time()
    # Under the minimum: raised to 500 ms.
    assert error(gui.call, "ui_invoke", name="Click Me", timeout_ms=1).code == "ui_timeout"
    assert 0.4 < time.time() - t0 < 3
    t0 = time.time()
    e = error(gui.call, "ui_set_value", automation_id="1001", text="must not appear", timeout_ms=8000)
    assert e.code == "ui_busy" and "not started" in e.message and time.time() - t0 < 4
    core.call(None, "go", {"timeout_ms": 100})
    assert gui.element("1002")["name"] == "Click Me"  # works again, no retry needed
    time.sleep(0.5)
    assert gui.element("1001").get("value", "") == ""  # the busy call never ran


def test_default_timeout_is_8_seconds(gui):
    gui.core.call(None, "break")
    t0 = time.time()
    assert error(gui.call, "ui_tree").code == "ui_timeout"
    assert 7.5 < time.time() - t0 < 10


def test_reader_answers_while_a_ui_call_waits(gui):
    core = gui.core
    core.call(None, "break")
    with ThreadPoolExecutor() as pool:
        tree = pool.submit(gui.call, "ui_tree", timeout_ms=15000)
        time.sleep(0.5)
        for method in ("status", "bp_list", "hello"):
            t0 = time.time()
            core.call(None, method)
            assert time.time() - t0 < 2, method
        assert not tree.done()
        core.call(None, "go", {"timeout_ms": 100})
        assert core.call(None, "status")["state"] == "running"
        assert tree.result(timeout=10)["root"]["name"] == "Agentic Test"  # finished late, within its time


class RawHost:
    """dbghost.exe without the Python client: records every message it writes."""

    def __init__(self, exe):
        self.proc = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     creationflags=0x08000000)
        self.messages = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.messages.append(json.loads(line))

    def send(self, mid, method, **params):
        self.proc.stdin.write(json.dumps({"id": mid, "method": method, "params": params}).encode() + b"\n")
        self.proc.stdin.flush()

    def replies(self, mid):
        return [m for m in self.messages if m.get("id") == mid and "event" not in m]

    def ask(self, mid, method, **params):
        self.send(mid, method, **params)
        assert wait_for(lambda: bool(self.replies(mid)), True, 30), f"no reply to {method}"
        return self.replies(mid)[0]


@pytest.mark.parametrize("host, app", [
    (HOST, TESTAPP), pytest.param(HOST32, TESTAPP32, marks=pytest.mark.x86)], ids=["x64", "x86"])
def test_one_reply_per_request_even_at_shutdown(host, app):
    h = RawHost(host)
    try:
        h.ask("launch", "launch", command_line=f'"{app}" gui', stop_at="none")
        for i in range(100):
            if h.ask(f"w{i}", "ui_windows")["result"]["count"]:
                break
            time.sleep(0.1)
        h.ask("break", "break")
        h.send("timed_out", "ui_tree", timeout_ms=600)
        assert wait_for(lambda: len(h.replies("timed_out")), 1) == 1
        h.send("busy", "ui_tree")
        assert wait_for(lambda: len(h.replies("busy")), 1) == 1
        h.ask("go", "go", timeout_ms=100)
        assert "result" in h.ask("after", "ui_tree")  # the late result of the first call has been dropped
        h.ask("break2", "break")
        h.send("running", "ui_tree", timeout_ms=20000)
        h.send("queued", "ui_tree", timeout_ms=20000)
        time.sleep(0.5)
        t0 = time.time()
        done = h.ask("end", "shutdown")
        assert h.proc.wait(timeout=5) == 0 and time.time() - t0 < 5
        h.reader.join(timeout=5)
    finally:
        h.proc.kill()
    assert done["result"]["target"]["outcome"] == "exited"
    codes = {mid: h.replies(mid)[0]["error"]["code"] for mid in ("timed_out", "busy", "running", "queued")}
    assert codes == {"timed_out": "ui_timeout", "busy": "ui_busy", "running": "session_ended",
                     "queued": "session_ended"}
    ids = [m["id"] for m in h.messages if "id" in m]
    assert len(ids) == len(set(ids)), "a request was answered twice"


def test_target_killed_during_a_ui_call(gui):
    gui.core.call(None, "break")
    with ThreadPoolExecutor() as pool:
        tree = pool.submit(gui.call, "ui_tree", timeout_ms=5000)
        time.sleep(0.3)
        r = gui.core.call(None, "terminate")
        assert r["target"]["outcome"] == "exited" and r["debugger"]["outcome"] == "ended"
        assert tree.exception(timeout=10) is None or tree.exception().code in ("ui_timeout", "ui_error", "not_found")
    assert gui.core.call(None, "status")["state"] == "no_target"
