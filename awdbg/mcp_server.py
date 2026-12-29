"""MCP server exposing live WinDbg (DbgEng) debugging as agent-friendly tools.

Run:  python -m awdbg.mcp_server [--shared] [--allow-shell]
  --shared       route sessions through the awdbg daemon, so the CLI sees the same sessions
  --allow-shell  allow WinDbg's .shell command (off by default)
"""

from __future__ import annotations

import argparse
import sys
from typing import Annotated, Any, Literal

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from .core import Core
from .host import HostError

INSTRUCTIONS = """\
Live user-mode debugging of Windows processes through the WinDbg engine (DbgEng).

Workflow
1. launch(command_line) or attach(pid=... | name=...). You get a session id and a stop report.
   32-bit and 64-bit targets both work: the matching debugger is picked automatically.
   A launched process stops at the loader breakpoint (stop_at="initial") before its own code
   runs; use stop_at="entry" or a symbol such as "myapp!main" to stop later.
2. While stopped (state "break"): stack, locals, threads, registers, read_memory, disassemble,
   evaluate, modules, bp_set / bp_list / bp_remove / bp_enable.
3. Resume with go, step or run_to. They wait up to timeout_ms for the next stop and return a
   stop report whose stop.reason says why (breakpoint, exception, step_complete, exit_process,
   interrupt, ...). If the target is still running the reply has state "running": call wait()
   to keep waiting or break_in() to interrupt. Only status, events and ui_* work while it runs.
4. To stop when a DLL loads (before its DllMain runs), use break_on_load(["mydll"]).
   To trace calls without stopping, give bp_set a command that prints and continues, e.g.
   command='.printf "open %mu\\n", poi(@esp+8); gc' (x86 stack arguments) or poi(@rdx) style on
   x64. For long traces run exec('.logopen C:\\path\\trace.log') first: everything printed goes there.
5. exec(command) runs any WinDbg command (k, dv /t, dx, !analyze -v, lm, ~*k ...). Long output
   is cut and the full text saved to a file whose path is returned (grep= filters lines).
6. end_session() when done: launched processes are terminated, attached ones detached. Check
   "verified": it is true only if the process was seen to exit (or, after detach, to be alive).
7. ui_* read and drive the target's windows while it RUNS. ui_timeout: the call started and may
   still take effect, so look before repeating it. ui_busy: it was not started; repeat it freely.

Expressions are MASM: numbers are hex by default (0n10 is decimal 10), symbols are
module!name, source lines are `file.cpp:42` (with backticks), registers are @rip / @rsp.
Every reply carries "state". The session argument can be omitted when only one is open.
"""

mcp = FastMCP("windbg", instructions=INSTRUCTIONS)
_backend: Any = None

RO = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
RUN = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
# Pressing a button or replacing text can delete or overwrite something in the application.
UI_ACT = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

SessionArg = Annotated[str | None, Field(description="Session id from launch/attach; optional if only one session is open")]
TimeoutArg = Annotated[int, Field(description="Max milliseconds to wait for the target to stop before returning state 'running'")]
ThreadArg = Annotated[int | None, Field(description="Engine thread id (the 'id' from threads(), like ~N in WinDbg); default: current thread")]
ExpireAfterArg = Annotated[float | None, Field(description="For unattended runs: end the session after this many seconds without a request (each request renews it). Default: never")]
ExpireActionArg = Annotated[Literal["auto", "detach", "terminate"], Field(description="How to end an expired session")]
UiTimeoutArg = Annotated[int | None, Field(description="Give up after this many ms (default 8000, at least 500)")]
HwndArg = Annotated[str | None, Field(description="Window to search under (hex like 0x11e3, or decimal), from ui_windows")]
UiPidArg = Annotated[int | None, Field(description="Instead of hwnd, search the process's main window; default: the debug target")]
TidArg = Annotated[int | None, Field(description="OS thread id instead of thread")]


def backend() -> Any:
    global _backend
    if _backend is None:
        _backend = Core()
    return _backend


async def _run(fn, *args, **kwargs) -> dict:
    try:
        return await anyio.to_thread.run_sync(lambda: fn(*args, **kwargs))
    except HostError as e:
        detail = ""
        if e.data.get("engine_output"):
            detail = f"\nengine output: {e.data['engine_output']}"
        if e.data.get("hr"):
            detail += f"\nHRESULT: {e.data['hr']}"
        state = e.data.get("state")
        raise ToolError(f"{e.code}: {e.message}{detail}" + (f"\n(state: {state})" if state else ""))


def _call(session: str | None, method: str, params: dict | None = None, **kw) -> Any:
    return _run(backend().call, session, method, params or {}, **kw)


# --- sessions ---------------------------------------------------------------------------


@mcp.tool(annotations=RUN)
async def launch(
    command_line: Annotated[str, Field(description="Executable path plus arguments, e.g. C:\\app\\app.exe --flag. Registered app names such as excel.exe or winword.exe are resolved to their full path")],
    stop_at: Annotated[str, Field(description="'initial' (loader breakpoint), 'entry' (exe entry point), 'none' (run), or a code location such as 'app!main'")] = "initial",
    cwd: Annotated[str | None, Field(description="Working directory for the process")] = None,
    env: Annotated[dict[str, str] | None, Field(description="Environment variables to add or override")] = None,
    symbol_path: Annotated[str | None, Field(description="Symbol path; default uses _NT_SYMBOL_PATH or the Microsoft symbol server with a local cache")] = None,
    source_path: Annotated[str | None, Field(description="Source search path")] = None,
    console: Annotated[Literal["new", "hidden"], Field(description="Console for console apps: a new window, or hidden")] = "new",
    child_processes: Annotated[bool, Field(description="Also debug child processes")] = False,
    timeout_ms: TimeoutArg = 30000,
    expire_after_s: ExpireAfterArg = None,
    expire_action: ExpireActionArg = "auto",
) -> dict:
    """Start a process under the debugger (32- or 64-bit; the matching debugger is chosen automatically). Returns the new session id and the first stop report."""
    return await _run(backend().launch, command_line, stop_at=stop_at, cwd=cwd, env=env,
                      symbol_path=symbol_path, source_path=source_path, console=console,
                      child_processes=child_processes, timeout_ms=timeout_ms,
                      expire_after_s=expire_after_s, expire_action=expire_action)


@mcp.tool(annotations=RUN)
async def attach(
    pid: Annotated[int | None, Field(description="Process id")] = None,
    name: Annotated[str | None, Field(description="Executable name such as app.exe (must be unique)")] = None,
    noninvasive: Annotated[bool, Field(description="Read-only attach: suspend and inspect, no breakpoints or stepping; safest for production processes")] = False,
    symbol_path: Annotated[str | None, Field(description="Symbol path")] = None,
    kill_on_exit: Annotated[bool, Field(description="Kill the process if the debugger host dies (default false: it is detached)")] = False,
    timeout_ms: TimeoutArg = 30000,
    expire_after_s: ExpireAfterArg = None,
    expire_action: ExpireActionArg = "auto",
) -> dict:
    """Attach to a running process. It stops in a debugger break-in thread; inspect, then go()."""
    return await _run(backend().attach, pid=pid, name=name, noninvasive=noninvasive,
                      symbol_path=symbol_path, kill_on_exit=kill_on_exit, timeout_ms=timeout_ms,
                      expire_after_s=expire_after_s, expire_action=expire_action)


@mcp.tool(annotations=RO)
async def list_processes(
    filter: Annotated[str | None, Field(description="Case-insensitive substring of the executable name; also returns command lines")] = None,
) -> dict:
    """List running processes (pid, name, arch) to find an attach target."""
    return await _run(backend().list_processes, filter)


@mcp.tool(annotations=RO)
async def list_sessions() -> dict:
    """List open debugging sessions with their state, expiry and log folder, and sessions closed because they expired or their debugger died."""
    return await _run(backend().list_sessions)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
async def end_session(
    session: SessionArg = None,
    action: Annotated[Literal["auto", "detach", "terminate"], Field(description="auto: terminate launched processes, detach from attached ones")] = "auto",
) -> dict:
    """End a session: terminate or detach from the target and stop its debugger host. "verified" says whether the target was seen to exit (or to stay alive after a detach)."""
    return await _run(backend().end, session, action)


@mcp.tool(annotations=RO)
async def status(session: SessionArg = None) -> dict:
    """Current state (running / break / exited), location, and the last stop report. Works while running."""
    return await _call(session, "status")


# --- execution control -------------------------------------------------------------------


@mcp.tool(annotations=RUN)
async def go(
    session: SessionArg = None,
    timeout_ms: TimeoutArg = 10000,
    handled: Annotated[bool | None, Field(description="At an exception: true = treat as handled (gh), false = pass to the program (gn). Default follows WinDbg; at a second-chance exception it is gn")] = None,
) -> dict:
    """Resume the target and wait for the next stop (breakpoint, exception, exit, ...)."""
    return await _call(session, "go", {"timeout_ms": timeout_ms, "handled": handled})


@mcp.tool(annotations=RUN)
async def step(
    kind: Annotated[Literal["over", "into", "out"], Field(description="over (p), into (t), or out (gu)")] = "over",
    count: Annotated[int, Field(description="Number of steps (over/into)")] = 1,
    level: Annotated[Literal["source", "instruction"] | None, Field(description="Step by source line or by instruction; default: source when line info exists")] = None,
    session: SessionArg = None,
    timeout_ms: TimeoutArg = 10000,
) -> dict:
    """Step the current thread and return the new location."""
    return await _call(session, "step", {"kind": kind, "count": count, "level": level, "timeout_ms": timeout_ms})


@mcp.tool(annotations=RUN)
async def run_to(
    location: Annotated[str, Field(description="Code location: module!function, address, or `file.cpp:42`")],
    session: SessionArg = None,
    timeout_ms: TimeoutArg = 10000,
) -> dict:
    """Resume until a location is reached (temporary breakpoint), or another stop happens first."""
    return await _call(session, "run_to", {"location": location, "timeout_ms": timeout_ms})


@mcp.tool(annotations=RUN)
async def break_in(session: SessionArg = None, timeout_ms: TimeoutArg = 5000) -> dict:
    """Interrupt a running target (like Ctrl+Break). Also cancels a long-running exec command."""
    return await _call(session, "break", {"timeout_ms": timeout_ms})


@mcp.tool(annotations=RO)
async def wait(session: SessionArg = None, timeout_ms: TimeoutArg = 10000) -> dict:
    """Wait for a running target to stop. Returns the stop report, or state 'running' on timeout."""
    return await _call(session, "wait", {"timeout_ms": timeout_ms})


# --- inspection --------------------------------------------------------------------------


@mcp.tool(annotations=RO)
async def stack(
    session: SessionArg = None,
    thread: ThreadArg = None,
    tid: TidArg = None,
    max_frames: Annotated[int, Field(description="Maximum frames to return")] = 50,
) -> dict:
    """Call stack with symbol, source file and line for each frame (inline frames included)."""
    return await _call(session, "stack", {"thread": thread, "tid": tid, "max_frames": max_frames})


@mcp.tool(annotations=RO)
async def threads(session: SessionArg = None) -> dict:
    """All threads with engine id, OS tid, name, and current location."""
    return await _call(session, "threads")


@mcp.tool(annotations=RO)
async def modules(
    session: SessionArg = None,
    filter: Annotated[str | None, Field(description="Case-insensitive substring of the module or image name")] = None,
) -> dict:
    """Loaded modules with base address, size, and symbol status (pdb / export / deferred / none)."""
    return await _call(session, "modules", {"filter": filter})


@mcp.tool(annotations=RO)
async def registers(
    session: SessionArg = None,
    names: Annotated[list[str] | None, Field(description="Register names, e.g. ['rip','rsp','xmm0']")] = None,
    all: Annotated[bool, Field(description="Every non-sub-register (large)")] = False,
    thread: ThreadArg = None,
    tid: TidArg = None,
) -> dict:
    """Register values (default: general-purpose registers of the current architecture)."""
    return await _call(session, "registers", {"names": names, "all": all or None, "thread": thread, "tid": tid})


@mcp.tool(name="locals", annotations=RO)
async def locals_(
    session: SessionArg = None,
    frame: Annotated[int, Field(description="Frame number from stack() (0 = innermost)")] = 0,
    depth: Annotated[int, Field(description="Expand structs/pointers this many levels (0-3)")] = 0,
    thread: ThreadArg = None,
    tid: TidArg = None,
) -> dict:
    """Arguments and local variables of a frame with types and values (needs private symbols)."""
    return await _call(session, "locals", {"frame": frame, "depth": depth, "thread": thread, "tid": tid})


@mcp.tool(annotations=RO)
async def read_memory(
    address: Annotated[str, Field(description="Address expression: 0x1234, @rsp, app!g_var, poi(@rcx+8)")],
    size: Annotated[int, Field(description="Bytes to read (max 65536)")] = 128,
    format: Annotated[Literal["hex", "bytes", "qwords", "dwords", "words", "pointers", "ascii", "utf16"], Field(description="hex = dump lines; pointers = values with symbols (like dps)")] = "hex",
    session: SessionArg = None,
) -> dict:
    """Read target memory. Unreadable pages end the read early (bytes_read tells how much)."""
    return await _call(session, "read_memory", {"address": address, "size": size, "format": format})


@mcp.tool(annotations=RO)
async def disassemble(
    address: Annotated[str | None, Field(description="Start address expression (default: current instruction @$ip)")] = None,
    count: Annotated[int, Field(description="Number of instructions (max 500)")] = 16,
    session: SessionArg = None,
) -> dict:
    """Disassemble instructions; marks function labels and the current instruction."""
    return await _call(session, "disassemble", {"address": address, "count": count})


@mcp.tool(annotations=RO)
async def evaluate(
    expression: Annotated[str, Field(description="MASM expression, e.g. @rax+0x10, poi(app!g_ptr), dwo(@rsp+8)")],
    session: SessionArg = None,
) -> dict:
    """Evaluate a MASM expression; integer results also come with decimal and nearest symbol. For C++ expressions use exec('?? expr') or exec('dx expr')."""
    return await _call(session, "evaluate", {"expression": expression})


@mcp.tool(annotations=RO)
async def events(
    session: SessionArg = None,
    since: Annotated[int | None, Field(description="Return events after this sequence number (default: after the last call)")] = None,
    max: Annotated[int, Field(description="Maximum events to return")] = 200,
) -> dict:
    """Debug events (module loads, threads, exceptions, breakpoint hits) plus pending debuggee output. Works while running."""
    return await _call(session, "events", {"since": since, "max": max})


# --- breakpoints -------------------------------------------------------------------------


@mcp.tool(annotations=RUN)
async def bp_set(
    location: Annotated[str, Field(description="module!function, address, or `file.cpp:42`. Unresolved names become deferred breakpoints that bind when the module loads")],
    condition: Annotated[str | None, Field(description="MASM condition; the breakpoint only stops when it is non-zero, e.g. dwo(app!g_count) > 0n10 or @rcx == 0")] = None,
    command: Annotated[str | None, Field(description="WinDbg command(s) to run when it stops")] = None,
    one_shot: Annotated[bool, Field(description="Delete after the first hit")] = False,
    kind: Annotated[Literal["code", "write", "read", "access", "execute"], Field(description="code breakpoint, or hardware data breakpoint (write / read = read-or-write / execute)")] = "code",
    size: Annotated[int | None, Field(description="Data breakpoint width: 1, 2, 4 or 8 (aligned)")] = None,
    pass_count: Annotated[int | None, Field(description="Stop only on the Nth hit")] = None,
    thread: ThreadArg = None,
    session: SessionArg = None,
) -> dict:
    """Set a breakpoint. The reply shows the resolved address, source line, and whether it is deferred."""
    return await _call(session, "bp_set", {
        "location": location, "condition": condition, "command": command, "one_shot": one_shot or None,
        "kind": kind, "size": size, "pass_count": pass_count, "thread": thread,
    })


@mcp.tool(annotations=RUN)
async def break_on_load(
    modules: Annotated[list[str] | None, Field(description="Module names to stop on, e.g. ['myaddin.dll', 'mscoree']; '*' and '?' wildcards work")] = None,
    clear: Annotated[bool, Field(description="Remove all module-load stops first")] = False,
    session: SessionArg = None,
) -> dict:
    """Stop the target when one of these modules loads (stop.reason 'load_module'). Unlike WinDbg's sxe ld, several modules can be watched at once."""
    return await _call(session, "break_on_load", {"modules": modules, "clear": clear or None})


@mcp.tool(annotations=RO)
async def bp_list(session: SessionArg = None) -> dict:
    """List breakpoints with resolved address, source line, condition and hit count."""
    return await _call(session, "bp_list")


@mcp.tool(annotations=RUN)
async def bp_remove(
    id: Annotated[int | Literal["all"], Field(description="Breakpoint id, or 'all'")],
    session: SessionArg = None,
) -> dict:
    """Delete a breakpoint (or all)."""
    return await _call(session, "bp_remove", {"id": id})


@mcp.tool(annotations=RUN)
async def bp_enable(
    id: Annotated[int, Field(description="Breakpoint id")],
    enabled: Annotated[bool, Field(description="true to enable, false to disable")] = True,
    session: SessionArg = None,
) -> dict:
    """Enable or disable a breakpoint without deleting it."""
    return await _call(session, "bp_enable", {"id": id, "enabled": enabled})


# --- raw commands ------------------------------------------------------------------------


@mcp.tool(name="exec", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
async def exec_command(
    command: Annotated[str, Field(description="Any WinDbg command line, e.g. 'k', 'dv /t', 'dx @$curthread', '!analyze -v', 'lm'. Several commands can be joined with ';'")],
    session: SessionArg = None,
    timeout_ms: Annotated[int, Field(description="Interrupt the command after this many ms")] = 60000,
    wait_ms: Annotated[int, Field(description="If the command resumes the target (g, p, t, gu), wait this long for the next stop")] = 10000,
    max_chars: Annotated[int | None, Field(description="Truncate output to this many chars (default 12000); the full text is saved to a file")] = None,
    grep: Annotated[str | None, Field(description="Keep only output lines matching this case-insensitive regex")] = None,
) -> dict:
    """Run a raw WinDbg command and return its text output. Use the structured tools first when one fits."""
    return await _call(session, "exec", {"command": command, "timeout_ms": timeout_ms, "wait_ms": wait_ms},
                       max_chars=max_chars, grep=grep)


# --- UI automation -----------------------------------------------------------------------
# Read and drive the target's GUI (dialogs, buttons, edit boxes) via UI Automation. These work
# while the target is RUNNING; while it is stopped at a breakpoint its UI thread is frozen, so a
# call to the target's own windows returns a ui_timeout error (let it run, then retry).


@mcp.tool(annotations=RO)
async def ui_windows(
    pid: Annotated[int | None, Field(description="Process id to list windows for; default: the debug target")] = None,
    all: Annotated[bool, Field(description="List windows of every process, not just one")] = False,
    include_hidden: Annotated[bool, Field(description="Include non-visible top-level windows")] = False,
    timeout_ms: UiTimeoutArg = None,
    session: SessionArg = None,
) -> dict:
    """List top-level windows (hwnd, pid, title, class, visible, rect). Default scope is the debug target's process."""
    return await _call(session, "ui_windows", {"pid": pid, "all": all or None,
                                               "include_hidden": include_hidden or None, "timeout_ms": timeout_ms})


@mcp.tool(annotations=RO)
async def ui_tree(
    hwnd: HwndArg = None,
    pid: UiPidArg = None,
    max_depth: Annotated[int, Field(description="How deep to walk the control tree")] = 8,
    max_nodes: Annotated[int, Field(description="Cap on the number of elements returned, the window included")] = 2000,
    raw: Annotated[bool, Field(description="Use the raw UIA view (every element) instead of the control view")] = False,
    timeout_ms: Annotated[int | None, Field(description="Give up after this many ms (default 8000, at least 500). A large window needs more: an Excel workbook takes 7-9 s")] = None,
    session: SessionArg = None,
) -> dict:
    """Dump a window's UI Automation control tree: control_type, name, automation_id, value, and the actions each control supports."""
    return await _call(session, "ui_tree", {"hwnd": hwnd, "pid": pid, "max_depth": max_depth,
                                            "max_nodes": max_nodes, "raw": raw or None, "timeout_ms": timeout_ms})


@mcp.tool(annotations=UI_ACT)
async def ui_invoke(
    name: Annotated[str | None, Field(description="Control name, e.g. a button's caption 'OK'")] = None,
    control_type: Annotated[str | None, Field(description="Control type to match, e.g. button, menuitem, tabitem, checkbox")] = None,
    automation_id: Annotated[str | None, Field(description="AutomationId to match; not always unique, so give control_type too")] = None,
    hwnd: HwndArg = None,
    pid: UiPidArg = None,
    action: Annotated[Literal["auto", "invoke", "select", "toggle", "expand", "collapse", "focus"], Field(description="Which action; auto performs the first of invoke, select, toggle, expand that the control accepts")] = "auto",
    index: Annotated[int, Field(description="If several controls match, pick the Nth (0-based)")] = 0,
    timeout_ms: UiTimeoutArg = None,
    session: SessionArg = None,
) -> dict:
    """Activate a control: click a button, select a tab/list item, toggle a checkbox, expand or collapse a list, or focus it. The control must match all of name / control_type / automation_id given."""
    return await _call(session, "ui_invoke", {"name": name, "control_type": control_type,
                                              "automation_id": automation_id, "hwnd": hwnd, "pid": pid,
                                              "action": action, "index": index or None, "timeout_ms": timeout_ms})


@mcp.tool(annotations=UI_ACT)
async def ui_set_value(
    text: Annotated[str, Field(description="Text to place in the control")],
    name: Annotated[str | None, Field(description="Control name to match")] = None,
    control_type: Annotated[str | None, Field(description="Control type to match, e.g. edit, combobox")] = None,
    automation_id: Annotated[str | None, Field(description="AutomationId to match")] = None,
    hwnd: HwndArg = None,
    pid: UiPidArg = None,
    index: Annotated[int, Field(description="If several controls match, pick the Nth (0-based)")] = 0,
    timeout_ms: UiTimeoutArg = None,
    session: SessionArg = None,
) -> dict:
    """Replace an edit/combo box's text via the UI Automation ValuePattern (focuses it first). Works for Office fields too. The control must match all of name / control_type / automation_id given."""
    return await _call(session, "ui_set_value", {"text": text, "name": name, "control_type": control_type,
                                                 "automation_id": automation_id, "hwnd": hwnd, "pid": pid,
                                                 "index": index or None, "timeout_ms": timeout_ms})


@mcp.tool(annotations=UI_ACT)
async def ui_walk_find(
    name: Annotated[str | None, Field(description="Exact element name")] = None,
    automation_id: Annotated[str | None, Field(description="Exact AutomationId")] = None,
    hwnd: HwndArg = None,
    pid: UiPidArg = None,
    occurrence: Annotated[int, Field(description="If several elements match, use the Nth (0-based); 'hits' tells how many there are")] = 0,
    max_depth: Annotated[int, Field(description="How deep to search; 'depth_limited' says if something lay deeper")] = 14,
    max_nodes: Annotated[int, Field(description="Most elements to visit; 'truncated' says if the search stopped there")] = 6000,
    action: Annotated[Literal["none", "auto", "invoke", "select", "toggle", "expand", "collapse", "set_value"], Field(description="What to do with the element; none only reports it. auto performs the first of invoke, select, toggle, expand that it accepts")] = "none",
    text: Annotated[str | None, Field(description="The value for action set_value")] = None,
    timeout_ms: UiTimeoutArg = None,
    session: SessionArg = None,
) -> dict:
    """Find an element by walking the raw view, then optionally act on it. Reaches elements that ui_invoke cannot see, such as Office's recent-file items. An element matches if its name OR its automation_id is equal; give at least one."""
    return await _call(session, "ui_walk_find", {"name": name, "automation_id": automation_id, "hwnd": hwnd,
                                                 "pid": pid, "occurrence": occurrence, "max_depth": max_depth,
                                                 "max_nodes": max_nodes, "action": action, "text": text,
                                                 "timeout_ms": timeout_ms})


@mcp.tool(annotations=UI_ACT)
async def ui_post_chars(
    text: Annotated[str, Field(description="Characters to type at the caret")],
    name: Annotated[str | None, Field(description="Control name to match")] = None,
    control_type: Annotated[str | None, Field(description="Control type to match, e.g. edit")] = None,
    automation_id: Annotated[str | None, Field(description="AutomationId to match")] = None,
    hwnd: HwndArg = None,
    pid: UiPidArg = None,
    index: Annotated[int, Field(description="If several controls match, pick the Nth (0-based)")] = 0,
    enter: Annotated[bool, Field(description="Press Enter afterwards")] = False,
    timeout_ms: UiTimeoutArg = None,
    session: SessionArg = None,
) -> dict:
    """Type into a native Win32 edit control (one with its own window handle, such as a file dialog's name box) by posting characters. Office's own fields ignore these: use ui_set_value there. Success means the characters were queued; read the control back to confirm."""
    return await _call(session, "ui_post_chars", {"text": text, "name": name, "control_type": control_type,
                                                  "automation_id": automation_id, "hwnd": hwnd, "pid": pid,
                                                  "index": index or None, "enter": enter or None,
                                                  "timeout_ms": timeout_ms})


def main(argv: list[str] | None = None) -> None:
    global _backend
    ap = argparse.ArgumentParser(prog="agentic-windbg-mcp", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--shared", action="store_true",
                    help="use the awdbg daemon so CLI and MCP share sessions")
    ap.add_argument("--allow-shell", action="store_true",
                    help="allow WinDbg's .shell command (runs programs on this machine); off by default")
    args = ap.parse_args(argv)
    if args.shared:
        from .daemon import DaemonBackend

        _backend = DaemonBackend()
    else:
        _backend = Core(allow_shell=args.allow_shell)
    try:
        mcp.run()
    finally:
        if isinstance(_backend, Core):
            _backend.shutdown()


if __name__ == "__main__":
    sys.exit(main())
