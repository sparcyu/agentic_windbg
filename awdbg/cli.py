"""awdbg: command-line front end for agent-friendly WinDbg debugging.

Every command prints JSON. Sessions live in a background daemon that the first command starts,
so a sequence of separate awdbg invocations drives one debugging session:

  awdbg launch --stop-at app!main C:\\app\\app.exe
  awdbg bp set app!compute --condition "@rcx == 0n3"
  awdbg go
  awdbg stack
  awdbg locals --depth 1
  awdbg x --grep count "dv /t"
  awdbg end

launch and x pass everything after the program or command through, so their options go first.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any

from .host import END_ACTIONS, HostError


def _env_pairs(items: list[str] | None) -> dict[str, str] | None:
    if not items:
        return None
    out = {}
    for it in items:
        k, sep, v = it.partition("=")
        if not sep:
            raise HostError("bad_params", f"--env expects KEY=VALUE, got '{it}'")
        out[k] = v
    return out


def _launch_line(parts: list[str]) -> str:
    """The command line for `launch PROGRAM ARGS...`, or for one argument holding a whole command line."""
    if len(parts) > 1:
        return subprocess.list2cmdline(parts)
    one = parts[0]
    # The shell has removed the quotes around a path with spaces; without them it reads as a program
    # and its arguments.
    return f'"{one}"' if " " in one and os.path.isfile(one) else one


def _control_args(p: argparse.ArgumentParser) -> None:
    """Options that pick one control: by properties, under a window or a process's main window."""
    p.add_argument("--name", help="control name, e.g. a button caption")
    p.add_argument("--type", dest="control_type", help="control type, e.g. button, edit, menuitem")
    p.add_argument("--automation-id")
    p.add_argument("--index", type=int, default=0, help="which match to use, from 0")
    _window_args(p)


def _window_args(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--hwnd", help="window handle from ui-windows (hex or decimal)")
    g.add_argument("--pid", type=int, help="use this process's main window (default: the debug target's)")


def _ui_timeout(p: argparse.ArgumentParser) -> None:
    p.add_argument("--timeout", type=int, metavar="MS",
                   help="give up after this long (default 8000, at least 500)")


def _expiry_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--expire-after", type=float, metavar="SECONDS",
                   help="end the session after this long without a command (default: never)")
    p.add_argument("--expire-action", choices=END_ACTIONS, help="how to end it then (default auto)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="awdbg", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", "--session", help="session id (default: the only open session)")
    ap.add_argument("--compact", action="store_true", help="print JSON on one line")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    p = sub.add_parser("launch", help="start a process under the debugger",
                       description="Options go BEFORE the program: everything after the program path is passed "
                                   "to the program. Example: awdbg launch --hidden --stop-at app!main app.exe -v")
    p.add_argument("command_line", nargs=argparse.REMAINDER, help="executable and its arguments")
    p.add_argument("--stop-at", default="initial", help="initial | entry | none | code location (default initial)")
    p.add_argument("--cwd")
    p.add_argument("--env", action="append", metavar="KEY=VALUE")
    p.add_argument("--symbol-path")
    p.add_argument("--source-path")
    p.add_argument("--hidden", action="store_true", help="hide the console window of console apps")
    p.add_argument("--children", action="store_true", help="also debug child processes")
    p.add_argument("--timeout", type=int, default=30000, metavar="MS")
    _expiry_args(p)

    p = sub.add_parser("attach", help="attach to a running process")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--pid", type=int)
    g.add_argument("--name")
    p.add_argument("--noninvasive", action="store_true", help="read-only attach")
    p.add_argument("--kill-on-exit", action="store_true")
    p.add_argument("--symbol-path")
    p.add_argument("--timeout", type=int, default=30000, metavar="MS")
    _expiry_args(p)

    p = sub.add_parser("ps", help="list running processes")
    p.add_argument("filter", nargs="?")
    sub.add_parser("sessions", help="list open sessions")
    p = sub.add_parser("end", help="end the session (terminate launched / detach attached)")
    p.add_argument("--action", choices=END_ACTIONS, default="auto")
    sub.add_parser("status", help="state, location, last stop")

    p = sub.add_parser("go", help="resume and wait for the next stop")
    p.add_argument("--timeout", type=int, default=10000, metavar="MS")
    h = p.add_mutually_exclusive_group()
    h.add_argument("--handled", dest="handled", action="store_true", default=None)
    h.add_argument("--not-handled", dest="handled", action="store_false")
    p = sub.add_parser("step", help="step over / into / out")
    p.add_argument("kind", nargs="?", choices=["over", "into", "out"], default="over")
    p.add_argument("-n", "--count", type=int, default=1)
    p.add_argument("--level", choices=["source", "instruction"])
    p.add_argument("--timeout", type=int, default=10000, metavar="MS")
    p = sub.add_parser("run-to", help="run until a location")
    p.add_argument("location")
    p.add_argument("--timeout", type=int, default=10000, metavar="MS")
    p = sub.add_parser("break", help="interrupt the running target")
    p.add_argument("--timeout", type=int, default=5000, metavar="MS")
    p = sub.add_parser("wait", help="wait for the target to stop")
    p.add_argument("--timeout", type=int, default=10000, metavar="MS")

    p = sub.add_parser("stack", help="call stack")
    p.add_argument("--thread", type=int)
    p.add_argument("--tid", type=int)
    p.add_argument("--frames", type=int, default=50)
    sub.add_parser("threads", help="list threads")
    p = sub.add_parser("modules", help="list modules")
    p.add_argument("filter", nargs="?")
    p = sub.add_parser("regs", help="registers")
    p.add_argument("names", nargs="*")
    p.add_argument("--all", action="store_true")
    p.add_argument("--thread", type=int)
    p.add_argument("--tid", type=int)
    p = sub.add_parser("locals", help="locals and arguments of a frame")
    p.add_argument("--frame", type=int, default=0)
    p.add_argument("--depth", type=int, default=0)
    p.add_argument("--thread", type=int)
    p.add_argument("--tid", type=int)
    p = sub.add_parser("mem", help="read memory")
    p.add_argument("address")
    p.add_argument("--size", type=int, default=128)
    p.add_argument("--format", default="hex",
                   choices=["hex", "bytes", "qwords", "dwords", "words", "pointers", "ascii", "utf16"])
    p = sub.add_parser("disasm", help="disassemble")
    p.add_argument("address", nargs="?")
    p.add_argument("-n", "--count", type=int, default=16)
    p = sub.add_parser("eval", help="evaluate a MASM expression")
    p.add_argument("expression")
    p = sub.add_parser("events", help="debug events and debuggee output")
    p.add_argument("--since", type=int)
    p.add_argument("--max", type=int, default=200)

    bp = sub.add_parser("bp", help="breakpoints").add_subparsers(dest="bpcmd", required=True, metavar="ACTION")
    p = bp.add_parser("set", help="set a breakpoint")
    p.add_argument("location")
    p.add_argument("--condition")
    p.add_argument("--command")
    p.add_argument("--one-shot", action="store_true")
    p.add_argument("--kind", default="code", choices=["code", "write", "read", "access", "execute"])
    p.add_argument("--size", type=int)
    p.add_argument("--pass-count", type=int)
    p.add_argument("--thread", type=int)
    bp.add_parser("list", help="list breakpoints")
    p = bp.add_parser("rm", help="remove a breakpoint")
    p.add_argument("id", help="breakpoint id or 'all'")
    p = bp.add_parser("on", help="enable a breakpoint")
    p.add_argument("id", type=int)
    p = bp.add_parser("off", help="disable a breakpoint")
    p.add_argument("id", type=int)

    p = sub.add_parser("break-on-load", help="stop when one of these modules loads")
    p.add_argument("modules", nargs="*")
    p.add_argument("--clear", action="store_true", help="remove all module-load stops first")

    p = sub.add_parser("ui-windows", help="list top-level windows (default: the debug target)")
    p.add_argument("--pid", type=int)
    p.add_argument("--all", action="store_true", help="every process, not just the target")
    p.add_argument("--include-hidden", action="store_true")
    _ui_timeout(p)

    p = sub.add_parser("ui-tree", help="dump a window's UI Automation control tree")
    _window_args(p)
    p.add_argument("--max-depth", type=int, default=8)
    p.add_argument("--max-nodes", type=int, default=2000)
    p.add_argument("--raw", action="store_true", help="raw UIA view (every element)")
    _ui_timeout(p)

    p = sub.add_parser("ui-invoke", help="click/select/toggle/expand a control",
                       description="auto performs the first of invoke, select, toggle, expand that the control "
                                   "accepts; it never collapses.")
    _control_args(p)
    p.add_argument("--action", default="auto",
                   choices=["auto", "invoke", "select", "toggle", "expand", "collapse", "focus"])
    _ui_timeout(p)

    p = sub.add_parser("ui-set-value", help="set an edit/combo box text (ValuePattern)")
    p.add_argument("text")
    _control_args(p)
    _ui_timeout(p)

    p = sub.add_parser("ui-walk-find", help="find an element by walking the raw view, then optionally act on it",
                       description="Reaches elements that ui-invoke cannot see, such as Office's recent-file items. "
                                   "Matches elements whose name OR automation id is equal to the given one. Without "
                                   "--action nothing is touched.")
    p.add_argument("--name")
    p.add_argument("--automation-id")
    _window_args(p)
    p.add_argument("--occurrence", type=int, default=0, help="which match to use, from 0")
    p.add_argument("--max-depth", type=int, default=14)
    p.add_argument("--max-nodes", type=int, default=6000)
    p.add_argument("--action", default="none",
                   choices=["none", "auto", "invoke", "select", "toggle", "expand", "collapse", "set_value"],
                   help="default none; auto as in ui-invoke; set_value needs --text")
    p.add_argument("--text", help="the value for --action set_value")
    _ui_timeout(p)

    p = sub.add_parser("ui-post-chars", help="type into a native Win32 edit by posting characters",
                       description="For controls with their own window handle, such as a file dialog's name box. "
                                   "Office's own fields ignore posted characters: use ui-set-value there. Success "
                                   "means the characters were queued; read the control back to see the result.")
    p.add_argument("text")
    _control_args(p)
    p.add_argument("--enter", action="store_true", help="press Enter afterwards")
    _ui_timeout(p)

    p = sub.add_parser("x", help="run a raw WinDbg command",
                       description="Options go BEFORE the command: everything after its first word is passed to "
                                   "WinDbg. Example: awdbg x --grep compute k")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.add_argument("--timeout", type=int, default=60000, metavar="MS")
    p.add_argument("--max-chars", type=int)
    p.add_argument("--grep")

    p = sub.add_parser("daemon", help="manage the background daemon")
    p.add_argument("action", choices=["run", "status", "stop"])
    return ap


def run_command(args: argparse.Namespace) -> Any:
    from .daemon import DaemonBackend, run as run_daemon

    if args.cmd == "daemon":
        if args.action == "run":
            run_daemon()
            return {"daemon": "exited"}
        backend = DaemonBackend(autostart=False)
        return backend.request("ping" if args.action == "status" else "shutdown")

    b = DaemonBackend()
    s = args.session
    c = args.cmd
    if c == "launch":
        if not args.command_line:
            raise HostError("bad_params", "launch needs a command line")
        parts = args.command_line[1:] if args.command_line[0] == "--" else args.command_line
        if not parts:
            raise HostError("bad_params", "launch needs a command line")
        return b.launch(_launch_line(parts), stop_at=args.stop_at, cwd=args.cwd, env=_env_pairs(args.env),
                        symbol_path=args.symbol_path, source_path=args.source_path,
                        console="hidden" if args.hidden else "new", child_processes=args.children or None,
                        timeout_ms=args.timeout, expire_after_s=args.expire_after,
                        expire_action=args.expire_action)
    if c == "attach":
        return b.attach(pid=args.pid, name=args.name, noninvasive=args.noninvasive or None,
                        kill_on_exit=args.kill_on_exit or None, symbol_path=args.symbol_path,
                        timeout_ms=args.timeout, expire_after_s=args.expire_after,
                        expire_action=args.expire_action)
    if c == "ps":
        return b.list_processes(args.filter)
    if c == "sessions":
        return b.list_sessions()
    if c == "end":
        return b.end(s, args.action)
    if c == "status":
        return b.call(s, "status")
    if c == "go":
        return b.call(s, "go", {"timeout_ms": args.timeout, "handled": args.handled})
    if c == "step":
        return b.call(s, "step", {"kind": args.kind, "count": args.count, "level": args.level,
                                  "timeout_ms": args.timeout})
    if c == "run-to":
        return b.call(s, "run_to", {"location": args.location, "timeout_ms": args.timeout})
    if c == "break":
        return b.call(s, "break", {"timeout_ms": args.timeout})
    if c == "wait":
        return b.call(s, "wait", {"timeout_ms": args.timeout})
    if c == "stack":
        return b.call(s, "stack", {"thread": args.thread, "tid": args.tid, "max_frames": args.frames})
    if c == "threads":
        return b.call(s, "threads")
    if c == "modules":
        return b.call(s, "modules", {"filter": args.filter})
    if c == "regs":
        return b.call(s, "registers", {"names": args.names or None, "all": args.all or None,
                                       "thread": args.thread, "tid": args.tid})
    if c == "locals":
        return b.call(s, "locals", {"frame": args.frame, "depth": args.depth, "thread": args.thread,
                                    "tid": args.tid})
    if c == "mem":
        return b.call(s, "read_memory", {"address": args.address, "size": args.size, "format": args.format})
    if c == "disasm":
        return b.call(s, "disassemble", {"address": args.address, "count": args.count})
    if c == "eval":
        return b.call(s, "evaluate", {"expression": args.expression})
    if c == "events":
        return b.call(s, "events", {"since": args.since, "max": args.max})
    if c == "bp":
        if args.bpcmd == "set":
            return b.call(s, "bp_set", {"location": args.location, "condition": args.condition,
                                        "command": args.command, "one_shot": args.one_shot or None,
                                        "kind": args.kind, "size": args.size, "pass_count": args.pass_count,
                                        "thread": args.thread})
        if args.bpcmd == "list":
            return b.call(s, "bp_list")
        if args.bpcmd == "rm":
            bid: Any = "all" if args.id == "all" else int(args.id)
            return b.call(s, "bp_remove", {"id": bid})
        return b.call(s, "bp_enable", {"id": args.id, "enabled": args.bpcmd == "on"})
    if c == "break-on-load":
        return b.call(s, "break_on_load", {"modules": args.modules or None, "clear": args.clear or None})
    if c == "ui-windows":
        return b.call(s, "ui_windows", {"pid": args.pid, "all": args.all or None,
                                        "include_hidden": args.include_hidden or None,
                                        "timeout_ms": args.timeout})
    if c.startswith("ui-"):
        params = {"hwnd": args.hwnd, "pid": args.pid, "timeout_ms": args.timeout}
        if c == "ui-tree":
            return b.call(s, "ui_tree", {**params, "max_depth": args.max_depth, "max_nodes": args.max_nodes,
                                         "raw": args.raw or None})
        params |= {"name": args.name, "automation_id": args.automation_id}
        if c == "ui-walk-find":
            return b.call(s, "ui_walk_find", {**params, "occurrence": args.occurrence, "max_depth": args.max_depth,
                                              "max_nodes": args.max_nodes, "action": args.action, "text": args.text})
        params |= {"control_type": args.control_type, "index": args.index or None}
        if c == "ui-invoke":
            return b.call(s, "ui_invoke", {**params, "action": args.action})
        if c == "ui-set-value":
            return b.call(s, "ui_set_value", {**params, "text": args.text})
        if c == "ui-post-chars":
            return b.call(s, "ui_post_chars", {**params, "text": args.text, "enter": args.enter or None})
    if c == "x":
        cmd = " ".join(args.command[1:] if args.command[:1] == ["--"] else args.command)
        return b.call(s, "exec", {"command": cmd, "timeout_ms": args.timeout},
                      max_chars=args.max_chars, grep=args.grep)
    raise HostError("bad_params", f"unknown command {c}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        out = run_command(args)
        code = 0
    except HostError as e:
        out = {"error": e.to_dict()}
        code = 1
    text = json.dumps(out, indent=None if args.compact else 1, ensure_ascii=False, default=str)
    sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
