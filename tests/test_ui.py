"""UI Automation tools, driven against the test app's 'gui' window."""

import time

import pytest

from awdbg.host import HostError

pytestmark = [pytest.mark.integration, pytest.mark.desktop]


def _launch_gui(core, app_cmd):
    core.launch(app_cmd("gui"), stop_at="none")
    for _ in range(80):
        w = core.call(None, "ui_windows", {})
        m = [x for x in w["windows"] if x["class"] == "AgenticTestWindow"]
        if m:
            return m[0]["hwnd"]
        time.sleep(0.25)
    pytest.fail("gui window never appeared")


def _flatten(node, out):
    out.append(node)
    for c in node.get("children", []):
        _flatten(c, out)


def test_ui_windows_scoped_to_target(core, app_cmd):
    _launch_gui(core, app_cmd)
    w = core.call(None, "ui_windows", {})
    assert any(x["class"] == "AgenticTestWindow" and x["title"] == "Agentic Test" for x in w["windows"])
    # default scope is the debug target only, so every window shares one pid
    assert len({x["pid"] for x in w["windows"]}) == 1


def test_ui_tree_shows_controls_and_actions(core, app_cmd):
    hwnd = _launch_gui(core, app_cmd)
    t = core.call(None, "ui_tree", {"hwnd": hwnd})
    assert t["root"]["control_type"] == "window"
    nodes = []
    _flatten(t["root"], nodes)
    assert any(n.get("control_type") == "button" and n.get("name") == "Click Me" for n in nodes)
    edit = next(n for n in nodes if n.get("control_type") == "edit")
    assert "set_value" in edit.get("actions", [])


def test_ui_set_value_then_invoke(core, app_cmd):
    hwnd = _launch_gui(core, app_cmd)
    r = core.call(None, "ui_set_value", {"hwnd": hwnd, "control_type": "edit", "text": "hello42"})
    assert r["ok"] and r["element"]["value"] == "hello42"
    r = core.call(None, "ui_invoke", {"hwnd": hwnd, "name": "Click Me"})
    assert r["action"] == "invoke"
    # the button sets the window title to clicked:<edit text> -- observe that round trip
    title = None
    for _ in range(30):
        w = core.call(None, "ui_windows", {})
        title = next((x["title"] for x in w["windows"] if x["hwnd"] == hwnd), None)
        if title == "clicked:hello42":
            break
        time.sleep(0.1)
    assert title == "clicked:hello42"


def test_ui_invoke_by_automation_id(core, app_cmd):
    hwnd = _launch_gui(core, app_cmd)
    r = core.call(None, "ui_invoke", {"hwnd": hwnd, "automation_id": "1002"})
    assert r["action"] == "invoke" and r["element"]["name"] == "Click Me"


def test_ui_times_out_when_target_frozen(core, app_cmd):
    hwnd = _launch_gui(core, app_cmd)
    core.call(None, "break", {"timeout_ms": 5000})
    with pytest.raises(HostError) as ei:
        core.call(None, "ui_tree", {"hwnd": hwnd, "timeout_ms": 1500})
    assert ei.value.code == "ui_timeout"
    # the host is still responsive after a timed-out UI call
    assert core.call(None, "status", {})["state"] == "break"


def test_ui_not_found_is_reported(core, app_cmd):
    hwnd = _launch_gui(core, app_cmd)
    with pytest.raises(HostError) as ei:
        core.call(None, "ui_invoke", {"hwnd": hwnd, "name": "No Such Button"})
    assert ei.value.code == "not_found"
