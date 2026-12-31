"""What the CLI and the MCP server send to the debugger host. Nothing is started here."""

import anyio
import pytest

from awdbg import cli, daemon, mcp_server
from awdbg.core import Session


class Recorder:
    """A backend that records requests, with the None values dropped as the real one does."""

    def __init__(self, *args, **kwargs):
        self.calls = []

    def _add(self, method, params):
        self.calls.append((method, {k: v for k, v in params.items() if v is not None}))
        return {}

    def call(self, session, method, params=None, max_chars=None, grep=None):
        self.shaping = {"max_chars": max_chars, "grep": grep}
        return self._add(method, params or {})

    def launch(self, command_line, **params):
        return self._add("launch", {"command_line": command_line, **params})


@pytest.fixture
def recorder(monkeypatch):
    r = Recorder()
    monkeypatch.setattr(daemon, "DaemonBackend", lambda *a, **k: r)
    monkeypatch.setattr(mcp_server, "_backend", r)
    return r


def by_cli(recorder, *argv):
    recorder.calls.clear()
    assert cli.main(list(argv)) == 0
    return recorder.calls[0]


def by_mcp(recorder, tool, **args):
    recorder.calls.clear()
    anyio.run(mcp_server.mcp.call_tool, tool, args)
    return recorder.calls[0]


# tool, MCP arguments, CLI arguments, the native parameters both must produce
UI_REQUESTS = [
    ("ui_windows", {}, [], {}),
    ("ui_windows", dict(pid=7, include_hidden=True, timeout_ms=900), ["--pid", "7", "--include-hidden", "--timeout", "900"],
     dict(pid=7, include_hidden=True, timeout_ms=900)),
    ("ui_tree", {}, [], dict(max_depth=8, max_nodes=2000)),
    ("ui_tree", dict(hwnd="0x1", raw=True, timeout_ms=20000), ["--hwnd", "0x1", "--raw", "--timeout", "20000"],
     dict(hwnd="0x1", raw=True, max_depth=8, max_nodes=2000, timeout_ms=20000)),
    ("ui_invoke", dict(name="OK"), ["--name", "OK"], dict(name="OK", action="auto")),
    ("ui_invoke", dict(automation_id="1", control_type="combobox", action="collapse", index=2, timeout_ms=700),
     ["--automation-id", "1", "--type", "combobox", "--action", "collapse", "--index", "2", "--timeout", "700"],
     dict(automation_id="1", control_type="combobox", action="collapse", index=2, timeout_ms=700)),
    ("ui_set_value", dict(text="", name="n", timeout_ms=600), ["", "--name", "n", "--timeout", "600"],
     dict(text="", name="n", timeout_ms=600)),
    ("ui_walk_find", dict(name="Recent"), ["--name", "Recent"],
     dict(name="Recent", occurrence=0, max_depth=14, max_nodes=6000, action="none")),
    ("ui_walk_find", dict(automation_id="a", pid=5, occurrence=3, max_depth=2, max_nodes=10, action="set_value",
                          text="v", timeout_ms=9000),
     ["--automation-id", "a", "--pid", "5", "--occurrence", "3", "--max-depth", "2", "--max-nodes", "10",
      "--action", "set_value", "--text", "v", "--timeout", "9000"],
     dict(automation_id="a", pid=5, occurrence=3, max_depth=2, max_nodes=10, action="set_value", text="v",
          timeout_ms=9000)),
    ("ui_post_chars", dict(text="abc", hwnd="0x2", control_type="edit"), ["abc", "--hwnd", "0x2", "--type", "edit"],
     dict(text="abc", hwnd="0x2", control_type="edit")),
    ("ui_post_chars", dict(text="é", automation_id="1148", index=1, enter=True, timeout_ms=800),
     ["é", "--automation-id", "1148", "--index", "1", "--enter", "--timeout", "800"],
     dict(text="é", automation_id="1148", index=1, enter=True, timeout_ms=800)),
]


@pytest.mark.parametrize("tool, args, argv, native", UI_REQUESTS)
def test_ui_requests_are_the_same_from_cli_and_mcp(recorder, tool, args, argv, native):
    assert by_cli(recorder, tool.replace("_", "-"), *argv) == (tool, native)
    assert by_mcp(recorder, tool, **args) == (tool, native)


def test_actions_offered(recorder):
    schemas = {t.name: t for t in anyio.run(mcp_server.mcp.list_tools)}
    verbs = {"auto", "invoke", "select", "toggle", "expand", "collapse"}
    choices = {t: set(schemas[t].inputSchema["properties"]["action"]["enum"]) for t in ("ui_invoke", "ui_walk_find")}
    assert choices == {"ui_invoke": verbs | {"focus"}, "ui_walk_find": verbs | {"none", "set_value"}}
    for tool, extra in (("ui-invoke", "set_value"), ("ui-walk-find", "focus")):
        with pytest.raises(SystemExit):
            cli.main([tool, "--name", "x", "--action", extra])
    for name, t in schemas.items():
        if name.startswith("ui_"):
            reads = name in ("ui_windows", "ui_tree")
            assert t.annotations.readOnlyHint is reads and bool(t.annotations.destructiveHint) is not reads, name


def test_text_is_required(recorder, capsys):
    for tool in ("ui-post-chars", "ui-set-value"):
        with pytest.raises(SystemExit):
            cli.main([tool, "--name", "x"])
    with pytest.raises(Exception, match="text"):
        by_mcp(recorder, "ui_post_chars", name="x")
    assert recorder.calls == []


# --- argument order: options first, then everything is the program's or WinDbg's -----------------


def test_raw_command_options(recorder):
    assert by_cli(recorder, "x", "--grep", "compute", "--timeout", "5", "k") == ("exec", {"command": "k", "timeout_ms": 5})
    assert recorder.shaping["grep"] == "compute"
    # after the command has begun, an option belongs to it
    assert by_cli(recorder, "x", "k", "--grep", "compute")[1]["command"] == "k --grep compute"
    assert recorder.shaping["grep"] is None
    assert by_cli(recorder, "x", "--", "--weird", "cmd")[1]["command"] == "--weird cmd"
    assert by_cli(recorder, "x", '.printf "--grep %d", 1')[1]["command"] == '.printf "--grep %d", 1'


def test_launch_command_line(recorder, tmp_path):
    folder = tmp_path / "with space"
    folder.mkdir()
    exe = folder / "app.exe"
    exe.write_bytes(b"MZ")

    def line(*argv):
        return by_cli(recorder, "launch", *argv)[1]

    r = line("--stop-at", "app!main", "app.exe")
    assert (r["command_line"], r["stop_at"]) == ("app.exe", "app!main")
    r = line("app.exe", "--stop-at", "app!main")  # the program's own argument
    assert (r["command_line"], r["stop_at"]) == ("app.exe --stop-at app!main", "initial")
    assert line(str(exe))["command_line"] == f'"{exe}"'
    assert line(str(exe), "a b", "c")["command_line"] == f'"{exe}" "a b" c'
    assert line(f'"{exe}" -x')["command_line"] == f'"{exe}" -x'  # one argument holding a command line
    assert line("app.exe -x")["command_line"] == "app.exe -x"
    assert line("--env", "A=b=c", "--env", "E=", "app.exe")["env"] == {"A": "b=c", "E": ""}
    r = line("--expire-after", "60", "--expire-action", "detach", "app.exe")
    assert (r["expire_after_s"], r["expire_action"]) == (60, "detach")


def test_grep_counts(tmp_path):
    s = Session("s1", None, tmp_path, "test")
    text = "00 app!compute\n01 app!main\n02 kernel32!Start"
    r = s.shape({"output": text}, 1, None, "compute")
    assert r["output"] == "00 app!compute"
    assert r["shaping"]["output"]["grep"] == {"pattern": "compute", "matched_lines": 1, "total_lines": 3}
    r = s.shape({"output": text}, 2, None, "nothing here")
    assert r["output"] == "" and r["shaping"]["output"]["grep"]["matched_lines"] == 0
