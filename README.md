# agentic_windbg

An agent-friendly wrapper around the WinDbg debugger engine (DbgEng) for **live user-mode
debugging** on Windows. Coding agents get structured JSON instead of screen-scraped debugger
text: stop reasons, source locations, typed locals, bounded output, and hints that say what to
do next.

You can drive it two ways:

- an **MCP server** (launch, attach, go, step, stack, locals, bp_set, exec, ...)
- the **`awdbg` CLI**, which prints JSON and keeps sessions alive between calls through a
  background daemon

```
 MCP client ──stdio──▶ mcp_server.py ─┐
                                      ├─▶ core.py ──JSON lines──▶ dbghost.exe ──▶ dbgeng.dll ──▶ target
 awdbg CLI ──pipe──▶ daemon.py ───────┘   (one dbghost per session)   (C++, DbgEng COM)
```

## Requirements

- Windows 10/11, x64 or ARM64. Targets can be 64-bit or 32-bit.
- **Debugging Tools for Windows** (Windows SDK feature): `dbgeng.dll` is loaded from
  `C:\Program Files (x86)\Windows Kits\10\Debuggers\<arch>`. The `dbgeng.dll` in System32 is
  too old.
- Visual Studio 2022 with the C++ workload (to build `dbghost.exe`)
- Python 3.10+ with the `mcp` package (`pip install mcp`)

## Build

```powershell
.\build.ps1          # dbghost.exe (Release) + test programs (Debug), x64 and x86
```

This writes `build\x64\Release\dbghost.exe` and `build\x86\Release\dbghost.exe`, and copies
both into `awdbg\bin\<arch>\` so that `pip install .` ships them.

In Visual Studio, open `agentic_windbg.sln`. To run the tests, use `build.ps1`: they need the
Release `dbghost.exe` together with the Debug test programs.

| Path | Contents |
|---|---|
| `DbgHost\` | `dbghost.exe`, the C++ DbgEng and UI Automation host |
| `TestApp\` | `testapp.exe`, the program the tests debug |
| `ExcelOpenTest\` | `excel_open_test.exe`, the C++ Excel UI test |
| `awdbg\` | Python package: MCP server, CLI and daemon |
| `tests\` | pytest suite; `tests\data\` has the example workbook |
| `third_party\` | nlohmann/json |
| `common.default.props`, `common.cpp.props` | output folders and compiler settings shared by the projects |

### 32-bit targets

32-bit programs such as 32-bit Office are debugged by the 32-bit `dbghost.exe`, which loads
the 32-bit engine from `Debuggers\x86`. The choice is automatic:

- `launch` reads the architecture from the executable's PE header.
- `attach` asks Windows whether the process is 32-bit.

Each reply says which debugger was used (`debugger_arch`) and what the target is
(`target.arch`). `list_processes` shows `arch` for every process.

If the 32-bit host hasn't been built, the 64-bit one takes over with a warning. It still works,
through Windows' 32-bit layer (WOW64), but stacks may show that layer;
`exec(".effmach x86")` switches the view.

`launch` also resolves registered application names, so `launch("excel.exe /x")` finds
Office's `EXCEL.EXE` the way the Start menu does. CreateProcess on its own doesn't check that
registration (the App Paths registry key).

## Use with an MCP client

Claude Code, straight from the source tree:

```powershell
claude mcp add windbg -e PYTHONPATH=C:\path\to\agentic_windbg -- python -m awdbg.mcp_server
```

Or after `pip install -e .`:

```powershell
claude mcp add windbg -- agentic-windbg-mcp
```

Options: `--shared` makes the MCP server and the `awdbg` CLI share sessions through the
daemon. `--allow-shell` enables WinDbg's `.shell` command, which is off by default.

With `--shared`, if the daemon is not running yet, the MCP server starts it. Some MCP clients
(the Python `mcp` SDK among them) run their server inside a kill-on-close job object. The daemon
then cannot outlive the client, and its sessions end when the client exits. Start the daemon
first (any `awdbg` command does) to avoid this.

A typical agent session:

```
launch(command_line="C:\\app\\app.exe --input x", stop_at="app!main")
bp_set(location="`parser.cpp:120`", condition="@rcx == 0")
go()                       → stop.reason = "breakpoint", location = parser.cpp:120
locals(depth=1)            → typed arguments and locals
stack()                    → frames with file:line
step(kind="over")          → stop.reason = "step_complete"
exec(command="!analyze -v", grep="FAILURE_BUCKET|SYMBOL_NAME")
end_session()
```

## Use from the command line

```powershell
$env:PYTHONPATH = "C:\path\to\agentic_windbg"   # not needed after pip install
python -m awdbg launch --hidden --stop-at testapp!compute build\x64\Debug\testapp.exe loop 3
python -m awdbg bp set '`testapp.cpp:47`'
python -m awdbg go
python -m awdbg stack
python -m awdbg locals --depth 1
python -m awdbg x --grep sum "dv /t"
python -m awdbg end
python -m awdbg daemon stop
```

Installed, the command is `awdbg`. `launch` and `x` pass everything after the program or command
through, so their options go **before** it: `x --grep compute k` filters, `x k --grep compute` sends
the option to WinDbg. The first command starts the daemon. It exits on its own after 30
idle minutes with no open sessions. `awdbg --help` lists every command.

For unattended runs, `launch --expire-after 600` (MCP: `expire_after_s`) ends the session after ten
minutes without a request; each request renews it. By default sessions never expire. `sessions`
shows the time left, and lists sessions that expired or whose debugger died as `recently_closed`,
with the result of the cleanup.

In Git Bash, MSYS rewrites arguments such as `/t` into paths. Prefix the command with
`MSYS_NO_PATHCONV=1` or use PowerShell.

## Tools

| Area | Tools |
|---|---|
| Sessions | `launch`, `attach` (pid or name, optionally noninvasive), `list_processes`, `list_sessions`, `end_session`, `status` |
| Execution | `go` (handled / not handled at exceptions), `step` (over / into / out, by source line or instruction), `run_to`, `break_in`, `wait` |
| Inspection | `stack`, `threads`, `modules`, `registers`, `locals`, `read_memory` (hex, qwords, pointers with symbols, strings), `disassemble`, `evaluate`, `events` |
| Breakpoints | `bp_set` (code, conditional, one-shot, pass count, per thread, hardware data), `bp_list`, `bp_remove`, `bp_enable`, `break_on_load` (stop when any of several modules loads) |
| UI automation | `ui_windows` (list a process's top-level windows), `ui_tree` (dump a window's UI Automation control tree, `raw=true` for the raw view), `ui_invoke` (click a button, select a tab/list item, toggle a checkbox, expand/collapse a collapsible), `ui_set_value` (type into an edit/combo box), `ui_walk_find` (locate an element by walking the raw view tree, then act on it), `ui_post_chars` (post typed characters into a located native control) |
| Anything else | `exec`: any WinDbg command, with a timeout, `grep`, and truncation to `max_chars` |

### UI automation

`ui_*` read and drive the target's GUI through Windows UI Automation — reading a modal dialog's
text, clicking its **OK**, or typing into an edit box. Controls are addressed by `name`,
`control_type` (button, edit, menuitem, tabitem, checkbox, …) and/or `automation_id`, scoped to
a window (`hwnd` from `ui_windows`) or a process (`pid`, defaulting to the debug target).

These run on their own COM worker thread, independent of the debug engine, so they work **while
the target is running**. While the target is stopped at a breakpoint its UI thread is frozen, so
a call to the target's own windows returns a `ui_timeout` error — let it run, then retry (or
point the call at another process). This replaces driving the GUI from external scripts.

Two things to know: an `automation_id` is not always unique (file dialog rows are numbered 0, 1,
2..., and the **Open** button is also `1`), so pass `control_type` with it. And don't close an
application by invoking its Close button; Excel can hang when it shuts down inside a UI
Automation call. Post it a close message instead.

Calls run one at a time and give up after `timeout_ms` (default 8000, at least 500). The two errors
mean different things:

- `ui_timeout`: the call was started. An action may still take effect once the target runs again,
  so look before you repeat it.
- `ui_busy`: an earlier call is stuck, and this one was **not** started. Repeating it is safe.

Other requests, such as `status` and `break_in`, are answered while a UI call waits.

`ui_invoke` takes `action`: `invoke`, `select`, `toggle`, `expand`, `collapse`, `focus`, or `auto`,
which performs the first of invoke, select, toggle, expand that the control accepts. `ui_tree` shows
the outcome (`toggle`, `expand_state`, `value`).

`ui_walk_find` exists because condition-based addressing cannot reach every actionable element:
some controls expose their actionable patterns only outside the control view, or only through the
raw-view tree. `ui_walk_find` walks the raw view (depth- and budget-bounded like `ui_tree`) to
locate an element whose `name` **or** `automation_id` is equal, and reports it. Only if you pass
`action` does it act: the `ui_invoke` verbs except `focus`, plus `set_value` with `text`. `hits` is
the number of matches, `nodes` the elements visited; `truncated` and `depth_limited` say that
`max_nodes` or `max_depth` cut the search short. `occurrence` selects among several matches. Example:
backstage recent-files items in Office expose Invoke only to a raw-view walk-locate.

`ui_post_chars` posts `WM_CHAR` messages (optionally finishing with a posted Enter) into the
located control's native window handle. Posted messages are delivered by the target's own UI
thread and need no foreground or activation rights; genuine Win32 edit controls (e.g. an Open
dialog's filename box) receive them verbatim, which completes an already-open dialog. Managed or
NetUI text sinks ignore posted messages — use `ui_set_value` there. Success means the characters
were queued, so read the control back to confirm.

### Replies

Every reply carries `state`: `no_target`, `running`, `break` or `exited`. A reply that reports
a stop also has:

- `stop.reason`, one of:
  - `initial_breakpoint`, `attach_breakpoint`, `attached_noninvasive`
  - `breakpoint` (with `breakpoint_id`, `breakpoint_hits`)
  - `breakpoint_instruction`
  - `exception` (with `code`, `name`, `first_chance` and, for access violations, `access` and `target_address`)
  - `step_complete`, `run_to_complete`, `interrupt`
  - `load_module` (from `break_on_load`; with `module`, `image`, `module_base`)
  - `resume_failed` (the engine refused to run, e.g. a breakpoint whose symbol no longer resolves)
  - `exit_process` (with `exit_code`)
  - `target_exited`
- `location`: `ip`, `symbol`, `function`, `file`, `line`
- `thread`, an `events` summary (module loads, thread starts and exits since the last stop),
  `debuggee_output` (OutputDebugString), and a `hint`

Errors have a stable `code` (`target_running`, `no_target`, `bad_expression`,
`memory_not_accessible`, `no_symbols`, `bad_location`, `noninvasive`, `ui_timeout`, `ui_busy`,
...) and a message written for the agent ("call wait or break first").

Text longer than `max_chars` (default 12000, or set `AGENTIC_WINDBG_MAX_CHARS`) is cut in the
middle. The full text is saved to the session's log folder and its path is returned. Each
session also writes `transcript.jsonl` and `dbghost.log` under
`%LOCALAPPDATA%\agentic_windbg\sessions\`.

## Safety

- **Attaching never kills the target.** If the debugger host dies, an attached process is
  detached, not terminated, unless you pass `kill_on_exit=true`. A launched process is
  terminated with its session.
- `end_session(action="auto")` detaches from attached processes and terminates launched ones. The
  reply separates what the debugger did (`debugger`) from what the process itself shows afterwards
  (`target`). `verified` is true only if a terminated process was seen to exit, or a detached one
  to be running. `ended` just means that the session is closed.
- `attach(noninvasive=true)` only suspends and reads the process: no breakpoints, no code
  changes. Use it on processes you cannot afford to disturb.
- WinDbg's `.shell` command is disabled unless you pass `--allow-shell`.
- A breakpoint at an address that is not an instruction boundary (for example `func+0x10` in
  the middle of an instruction) is created disabled, with a warning, rather than corrupting the
  code.

## Configuration

| Variable | Meaning |
|---|---|
| `_NT_SYMBOL_PATH` | Symbol path. Default: `srv*%LOCALAPPDATA%\agentic_windbg\symbols*https://msdl.microsoft.com/download/symbols` |
| `AGENTIC_WINDBG_HOST` | Path to the 64-bit `dbghost.exe` |
| `AGENTIC_WINDBG_HOST_X86` | Path to the 32-bit `dbghost.exe` |
| `AGENTIC_WINDBG_DBGENG_DIR` | Folder holding the `dbgeng.dll` to load |
| `AGENTIC_WINDBG_HOME` | Data folder (default `%LOCALAPPDATA%\agentic_windbg`) |
| `AGENTIC_WINDBG_MAX_CHARS` | Default output truncation |
| `AGENTIC_WINDBG_DAEMON_IDLE` | Seconds of inactivity, with no sessions open, before the daemon exits (default 1800) |
| `AGENTIC_WINDBG_PIPE` | Daemon pipe name (default `agentic-windbg-<user>`) |
| `DBGHOST_TRACE=1` | Engine-loop tracing to `dbghost.log` |

## dbghost protocol

`dbghost.exe` can be used without the Python layer. It reads one JSON request per line on stdin
and writes one JSON response per line on stdout:

```
→ {"id": 1, "method": "launch", "params": {"command_line": "app.exe", "stop_at": "entry"}}
← {"id": 1, "result": {"state": "break", "stop": {...}, "location": {...}}, "state": "break"}
← {"id": 2, "error": {"code": "target_running", "message": "..."}, "state": "running"}
```

At startup it writes `{"event": "ready", ...}`. Requests may be sent while an earlier one is
still waiting: `status`, `events`, `wait` and `break` are answered while the target runs.

## Design notes

- **The engine thread waits with `WaitForEvent(INFINITE)` and leaves the wait only for a real
  debug event or an explicit break-in.** For a live user-mode target, returning from
  `WaitForEvent` any other way (a finite timeout, or `DEBUG_INTERRUPT_EXIT`) leaves DbgEng in
  BREAK status with no current process or thread while the target keeps running. In that state
  every thread, stack and expression query fails. Timeouts are therefore handled outside the
  engine. A reader thread answers `status` and `wait` from cached state, and a watchdog applies
  passive interrupts to commands that run past `timeout_ms`.
- **Kill-on-exit for attached processes.** `DebugSetProcessKillOnExit` has no effect here,
  because DbgEng owns the debug object rather than the thread's TEB. dbghost finds its
  `DebugObject` handles and clears `DEBUG_KILL_ON_CLOSE` on them directly.
- **Stop reasons.** DbgEng's "last event" is sticky: after a step, it still names the previous
  breakpoint. dbghost records events in its own callbacks. An event counts as the cause of a
  stop only if it arrived since the last resume and matches the current instruction pointer.
  Otherwise the stop is a step, run-to or interrupt.
- **Ambiguous names.** A plain `module!name` can match several addresses. In 32-bit
  `kernelbase`, for example, `RegOpenKeyExW` matches the real function and a shared stub that
  the linker merged with dozens of identically coded functions. DbgEng picks the first match,
  which can be the stub. `bp_set` uses the module's export-table entry instead. If the name
  isn't exported, it uses the one candidate that is a real function start, skipping inline call
  sites. The reply lists the candidates. Deferred breakpoints are corrected the same way when
  their module loads.
- **Engine refuses to resume.** A deferred breakpoint whose module has loaded but whose name
  never resolves (a typo, for example) makes DbgEng refuse to run the target. The session then
  stops with reason `resume_failed` and names the breakpoint; remove it and `go` again. Setting
  a breakpoint at a module's own load stop, before its symbols resolve, binds an exported name
  through the export table and refuses other names instead of leaving such a breakpoint.
- **Tracing without stopping.** Give `bp_set` a command that prints and resumes, such as
  `.printf "open %mu\n", poi(@esp+8); gc`. Run `exec(".logopen <file>")` first so a long trace
  goes to a file and not into replies.
- Some commands, such as `.sleep`, do not check for interrupts. `exec` waits for them to finish
  and marks the reply `timed_out`.

## Tests

```powershell
python -m pytest                                  # everything
python -m pytest -m "not desktop"                 # opens no windows
python -m pytest -m "desktop and not excel"       # UI automation of testapp's window
python -m pytest -m excel                         # a real Excel
```

The last two need an interactive desktop. Leave it alone while they run: a drop-down list closes
when another window is activated.

The integration tests drive `testapp.exe` (project `TestApp`: loop, crash, C++ throw, `__debugbreak`,
a waiting worker for attach, and a `gui` window for UI automation) through the whole stack,
including the CLI and daemon. The x64 and x86 builds are both tested. Tests whose build outputs
are missing are skipped.

### Excel UI test (C++)

`ExcelOpenTest\excel_open_test.cpp` drives a real, private Excel through `dbghost.exe`: start
screen > **Open** > **Browse** > type the path > **Open**, then it checks cell values and closes
Excel. The suite runs it too (`-m "not excel"` leaves it out), and it works on its own:

```powershell
build\x64\Debug\excel_open_test.exe                  # opens tests\data\awdbg_example.xlsx
build\x64\Debug\excel_open_test.exe C:\path\my.xlsx  # any other workbook; prints A1
build\x64\Debug\excel_open_test.exe --strict         # Excel must also exit by itself, with code 0
```

Excel sometimes closes its last window but keeps its process running, with or without a debugger.
Without `--strict` that still passes, labeled `PASSED (workbook only)`; with it, as in the suite, it
fails. The `RESULT` line reports the workbook, windows, process exit, exit code and forced cleanup
separately. The suite also plays these outcomes with a fake host, without Excel.

It exits with 0 (passed), 1 (failed) or 2 (Excel is not installed), and needs an English Excel.

## Scope

The scope is live user-mode debugging only: launch, attach and noninvasive attach. Crash
dumps, kernel debugging and Time Travel Debugging are not covered yet.

## License

MIT. `third_party/nlohmann` is nlohmann/json 3.12.0, under the MIT license.
