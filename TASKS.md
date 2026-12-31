# agentic_windbg implementation tasks

The first milestone is a repeatable 32-bit Excel run through the public tools, with evidence of what
loaded and how the process ended. Start with **AW-01**. Each checkbox represents a change with its own
acceptance test. Check it after recording the tests run, their results and any remaining gaps. Keep
skipped desktop scenarios open.

## Architecture and baseline

Keep the Python CLI, MCP server, session management and scripting API. Keep DbgEng and UI Automation
(UIA) inside a separate C++ `dbghost.exe` per session. Use the existing JSON-lines protocol, request
IDs, structured errors and per-session logs. Preserve direct native clients, including `ExcelOpenTest`,
and both private and shared sessions.

A 64-bit Python process can drive both hosts today. An in-process
[nanobind extension](https://nanobind.readthedocs.io/en/latest/) would still need a separate process to
load 32-bit native code from 64-bit Python under
[Windows architecture rules](https://learn.microsoft.com/en-us/windows/win32/winprog64/process-interoperability).
Defer embedding Python or rewriting the clients in C++. Revisit bindings for a measured CPU bottleneck,
or a native client if deployment requires a Python-free installation.

### Review baseline at `7bd5486`

- Both bundled hosts started under 64-bit Python and reported protocol 1. Each recognized `ui_walk_find`
  and `ui_post_chars` and rejected missing required parameters. The review did not drive a real window.
- The headless run had 29 passes and eight deselected GUI/Excel cases. The CLI filtering assertion in
  AW-07 can pass even when filtering is absent.
- After 30 warm-up calls per host, 1,000 sequential `HostClient.call("hello")` requests per host took
  0.120 ms median on x86 and 0.099 ms on x64. Both 95th percentiles were about 0.174 ms. This measures a
  small, warm Python-to-host round trip only. Use AW-15 for actual workload measurements.

## P0 — Make UI actions and shutdown results dependable

- [x] **AW-01 — Expose raw-view search and native typing through the CLI and MCP.**

  [Native dispatch](DbgHost/uia.cpp#L565) supports six UI methods. The [CLI](awdbg/cli.py#L142) and
  [MCP server](awdbg/mcp_server.py#L371) expose four. Add parser definitions, dispatch, MCP signatures,
  help and tests for the missing two. Reuse `Core.call` and the existing native handlers.

  | Native and MCP method | CLI command | Contract |
  | --- | --- | --- |
  | `ui_walk_find` | `ui-walk-find` | Scope by window or PID. Require `name` or `automation_id`. Preserve native OR matching, zero-based `occurrence`, `max_depth=14` and `max_nodes=6000`. Default to `action="none"`. Allow a supported action and optional text on the matched element. |
  | `ui_post_chars` | `ui-post-chars` | Pass the existing control selectors, `index`, required `text` and optional `enter`. Distinguish a native edit control from an Office NetUI field that needs `ui_set_value`. |

  **Verify** by comparing captured CLI and MCP requests with native JSON. Cover zero and duplicate
  matches, a depth or node limit, missing text, missing native handle and an unsupported action. Run
  [TestApp GUI tests](tests/test_ui.py) on both architectures using
  [the x86 fixture](tests/test_x86.py#L175) for 32-bit coverage. Assert a default walk has no side
  effect, an explicit invocation changes the window and posted Unicode text can be read back. Check
  `hits`, `matched`, `nodes` and `truncated`. Verify the reported count with a one-node budget in both
  [op_walk_find](DbgHost/uia.cpp#L460) and [op_tree](DbgHost/uia.cpp#L259). Fix any off-by-one errors.

- [x] **AW-02 — Complete action and timeout support.**

  Expose explicit `expand` and `collapse` on `ui_invoke` and the new walker. Follow
  [apply_action](DbgHost/uia.cpp#L314) for each operation. Keep `focus` specific to `ui_invoke`, require
  text for `set_value` and document the `auto` order. Add `timeout_ms` to the MCP UI methods and
  `--timeout` in milliseconds to their CLI equivalents. Preserve the
  [native default of 8,000 ms and minimum of 500 ms](DbgHost/uia.cpp#L593). The Excel harness reports
  7–9 seconds for a workbook tree walk.

  **Verify** that omitted and explicit timeouts reach the correct host behavior, a frozen test window
  returns `ui_timeout`, an outstanding request can yield `ui_busy` and the next call works after
  recovery. Test expand and collapse on a suitable fixture and check the resulting state. Give
  action-capable MCP tools appropriate annotations.

- [x] **AW-03 — Report failed UI operations and keep the reader responsive.**

  [The reader](DbgHost/host.cpp#L751) waits for `UiaService::call` even though UIA has a worker.
  Reproduce a slow call and issue `status` concurrently. If blocked, return UI results asynchronously by
  request ID while preserving the single outstanding UI job. Keep DbgEng calls on the engine thread.
  Check [SetFocus](DbgHost/uia.cpp#L367) and [PostMessageW](DbgHost/uia.cpp#L490) results. Report failed
  or partial posts with the OS error. A successful post confirms queuing only.

  **Verify** that status can complete before a deliberately delayed UI request. Exercise timeout, late
  completion, host shutdown and a disappearing control. Expect one response per request, no automatic
  replay of an action and no false success for failed focus or typing.

- [x] **AW-04 — Separate debugger shutdown from confirmed target exit.**

  [Host::end_session](DbgHost/host.cpp#L1662) logs failed `EndSession` calls and clears state.
  [Core.end](awdbg/core.py#L206) can return `ended=true` after a warning, and
  [HostClient.close](awdbg/host.py#L191) can send shutdown again. Give one layer responsibility for
  shutdown. Return requested and effective action, debugger outcome, any HRESULT and independently
  observed target outcome. Preserve existing success fields for compatible clients. Record unverified
  outcomes explicitly in the transcript.

  **Verify** normal exit, explicit termination, successful detach, failure, timeout, a dead host and
  repeated close. Use a failing test double for error paths. Under `auto`, launched targets retain their
  termination policy and attached targets detach. Confirm an attached test process remains alive and
  responsive. Reject invalid action names before calling the engine.

- [x] **AW-05 — Make clean Excel shutdown an explicit test result.** Depends on AW-04.

  [ExcelUi::close](ExcelOpenTest/excel_open_test.cpp#L211) can return false after the last window
  disappears. [The caller](ExcelOpenTest/excel_open_test.cpp#L331) still prints `PASSED` and exits zero.
  Report workbook validation, window closure, observed process exit, exit code and forced cleanup
  separately. Use the existing posted close request for the owned window. Add a strict lifecycle mode
  and make [the Excel test](tests/test_excel_open.py) exercise it. Retain a clearly labeled
  workbook-only result if needed.

  **Verify** that strict success requires the expected workbook values and an observed `exit_process`
  with code 0. A timeout without windows, remaining dialog, nonzero exit or job-object cleanup must fail
  strict mode. Cover these outcomes without Office using a fake host, then run the real workbook case.
  Preserve the explicit missing-Excel skip.

- [x] **AW-06 — Recover abandoned sessions without disrupting persistent CLI use.** Depends on AW-04.

  [The idle watcher](awdbg/daemon.py#L122) only exits with no sessions.
  [Core.list_sessions](awdbg/core.py#L230) reports dead hosts but leaves entries. Reap dead hosts
  safely. Add opt-in, renewable session expiry for unattended runs with last activity, expiry and
  cleanup result visible to clients. Keep normal shared CLI sessions persistent across commands. Protect
  active requests and handle a simultaneous manual close.

  **Verify** using a controlled clock, a disconnected client and two sessions. Expire only the opted-in
  idle session. Detach a paused attached TestApp and check that it resumes. Apply the configured policy
  to a launched test process. Confirm the other session still works and the empty daemon can go idle.

- [x] **AW-07 — Fix CLI examples and the false-positive filtering test.**

  [The parser](awdbg/cli.py#L175) consumes the rest of the line as the debugger command.
  [The integration test](tests/test_integration.py#L218) runs `awdbg x k --grep compute`, leaving
  `grep=None`, then accepts any output. Use `awdbg x --grep compute k` and keep options before the raw
  command. Correct the module example to `awdbg launch --stop-at app!main app.exe`. Preserve arguments
  intended for the target and debugger.

  **Verify** parsed options and the exact forwarded command. Assert `shaping.output.grep` counts,
  matching lines only and a zero-match case. Cover a literal option inside raw command text, a quoted
  executable path containing spaces with and without arguments, and a target argument named `--stop-at`.

## P1 — Keep Python, CLI, MCP and the native protocol in sync

- [ ] **AW-08 — Define one command contract and check it in tests.** Start with AW-01 and AW-02.

  Inventory native methods, public names and aliases, parameter types, defaults, supported actions,
  result fields and intended visibility. Describe deliberate differences such as native-only lifecycle
  calls and client-only session management. Use the contract to generate repetitive Python wrappers and
  validate CLI dispatch and MCP schemas. Keep handwritten behavior where argument translation is needed.
  Make unsupported capabilities on older hosts produce an actionable error.

  **Verify** that a missing public method, changed default or missing action fails a contract test.
  Compare the actual MCP `list_tools()` results and requests captured through each client with the
  native contract on x86 and x64. Test required fields, zero, false and omitted values. Keep the
  protocol compatible with the direct C++ harness.

- [ ] **AW-09 — Publish a typed Python scripting API.** Depends on AW-04 and AW-08.

  Build on [Core](awdbg/core.py#L119), [HostClient](awdbg/host.py#L71) and the
  [daemon backend](awdbg/daemon.py). Export a documented client and session handle from
  [awdbg](awdbg/__init__.py). Provide context management, typed operations and results, structured
  exceptions, explicit session selection and a low-level escape hatch. Share lifecycle, timeouts, output
  limits, filtering and transcript behavior with the CLI and MCP. Document ownership when connecting to
  an existing shared session.

  **Verify** with runnable examples that import the public package, launch TestApp, inspect a stop,
  resume, read output and clean up on success and exception. Attach to a second test process and check
  it survives. Exercise private and shared sessions, both target architectures and an ambiguous session
  selection.

- [ ] **AW-10 — Check target and add-in compatibility before launching Excel.**

  [Core.launch](awdbg/core.py#L175) correctly picks a host from the executable alone. Add an explicit
  preflight for a supplied executable and native module path using [winutil](awdbg/winutil.py#L36).
  Report resolved paths, PE machine types, selected host, any fallback warning and the compatibility
  verdict. Expose the check to Python, CLI and MCP. Use it before the XLL tests. Keep general launch
  free of guesses about file arguments.

  **Verify** without starting Excel. Accept x86/x86 and x64/x64. Reject both mismatches in strict XLL
  runs, even if an alternate debugger host is available. Distinguish unreadable, malformed and unknown
  files. Check App Paths resolution, spaces and a missing x86 host. The original G11 pairing was x86
  Excel (`0x014C`) with an x64 XLL (`0x8664`).

- [ ] **AW-11 — Verify installation and correct the public instructions.** Depends on AW-08.

  [The README](README.md) claims 25 MCP tools. The review enumerated 30, with only four UI methods.
  Remove the stale count or derive it from the contract. Update
  [MCP instructions](awdbg/mcp_server.py#L24) to explain UI calls while running, frozen target windows,
  selector differences, timeout recovery and CLI option order. Document both checkout and installed
  entry points, host lookup and shared mode. The review shell could import the checkout but neither
  console entry point was on PATH. This is a local setup observation, so check installation before
  diagnosing a packaging defect.

  **Verify** from a clean environment outside the source tree. Build both hosts before packaging.
  Inspect the installed package for both binaries and run `awdbg --help` and
  `agentic-windbg-mcp --help`. Start a test MCP client, enumerate tools and exercise a TestApp session.
  Repeat via `python -m awdbg` and `python -m awdbg.mcp_server` from the checkout. Check that shared
  mode sees a CLI session and private mode stays isolated.

## P1 — Exercise Excel through the public tools

Use `C:\Projects\SdRtd\docs\registry-free-com-design.md`, sections G10, G11, G12 and H, for the
product-specific experiment matrix. Keep that matrix in SdRtd. Implement the reusable harness here, with
configurable paths and a separate IPA test profile. The local positive control is 32-bit Excel with
`C:\Projects\SdRtd\Debug\Win32\IpaAddin.xll`. The existing
[workbook test](ExcelOpenTest/excel_open_test.cpp#L299) checks A1 and D7 and has no XLL assertions.

- [ ] **AW-12 — Add an opt-in Excel XLL lifecycle harness.** Depends on AW-05, AW-09 and AW-10.

  Use one isolated test profile, one owned Excel instance and one load route per run. Accept explicit
  Excel, XLL and log paths. Capture the run ID, time range or log offset, process and window identity,
  Office version, build, machine types, selected debugger and loaded module path. Tie UI, debugger and
  fresh XLL log events to that run. Where available, verify the Excel application object belongs to the
  same window and PID. Report ambiguity instead of selecting the first running instance.

  Save a structured result beside the transcript. Record prompts, policy blocks, `xlAutoOpen` begin/end,
  first and retry HRESULTs, deferred calls, `GetCustomUI`, `RibbonLoad` with `gotUi=1`, tab count, About
  result, `xlAutoClose` and process outcome. Compare relevant IPA ProgID, CLSID and Office add-in keys
  in both registry views before, during and after the run. An empty final snapshot proves cleanup only.
  Require time-resolved write evidence for any claim of zero writes. Restore only settings changed by
  the test.

  **Verify** with recorded or synthetic fixture events for wrong PID, stale logs, blocked load, XLL
  loaded without ribbon, delayed connection, duplicate tabs and failed cleanup. Keep the workbook
  fixture independent. Gate live XLL tests on explicit configuration and report missing prerequisites as
  skips. Never close an unrelated Excel instance.

- [ ] **AW-13 — Reproduce the G10 interactive positive control.** Depends on AW-01 through AW-03 and AW-12.

  Start the matching Excel with the test XLL unloaded. In File → Open, locate the verified recent XLL
  item using a raw walk, then invoke it through the public interface. G10 succeeded with this route. A
  raw tree dump followed by a condition-based search can lose the actionable element. Record a missing
  recent item as a setup issue and label any Browse run separately.

  **Verify** the exact module path, fresh `xlAutoOpen`, connection result, ribbon callbacks, one visible
  **IDM Data Monitor** tab and a working **Account → About** dialog. Close normally and check teardown.
  Report UI rendering and callback evidence separately. G10 observed temporary registration and
  callbacks, while visible rendering still needs confirmation.

- [ ] **AW-14 — Reproduce G11 after a normal restart.** Depends on AW-12 and the AW-13 control.

  Enable the matching XLL via Excel Add-In Manager in the test profile. Verify graceful exit and record
  Excel's saved `Options\OPEN` and `OPENn` values. Launch Excel normally without arguments or a
  workbook. Record idle state before any formula, macro or command. Keep command-line XLL loading and
  COM registration experiments separate. Do not require `xlAutoAdd` on restart.

  **Verify** a new PID and fresh activation evidence. Classify the result as blocked before load, loaded
  without connection, connected automatically or connected only after a recorded callback. Apply the G12
  guarded retry only after capturing the idle result. Repeat the ribbon and teardown checks from AW-13
  and repeat successful startup on Win32 Release. Preserve the distinction between a failed product
  experiment and a broken test harness.

## P2 — Measure before optimizing

- [ ] **AW-15 — Benchmark real workloads and batch calls where justified.** Depends on AW-08 and AW-09.

  Reproduce the warm `hello` measurement, then time process startup, small queries, large replies, UI
  walks and a repeated inspection sequence. Compare direct host, Python SDK, shared CLI and MCP costs.
  Record payload sizes, sample counts, median and p95 for both architectures. Separate engine and UI
  wait time from transport, serialization and logging.

  **Verify** whether batching improves a measured workload. If useful, add an optional bounded, ordered
  batch for independent read-only inspections at one stop. Preserve per-item results, errors and log
  entries. Stop on a state change and reject lifecycle or resume operations. Compare output and
  end-to-end timing with individual calls. If the gain is negligible, record that result and retain
  individual calls.

## Verification and handoff

Run from the repository root. These are the baseline commands for the current tree.

```powershell
.\build.ps1
python -m pytest -q -rs -m 'not desktop'
python -m pytest -q -rs -m 'desktop and not excel'
python -m pytest -q -rs -m 'excel'
```

The last two test commands need an interactive desktop, left alone while they run. The Excel case
expects English Excel. Tests that open windows carry the `desktop` marker, so headless contract tests
stay in the default automated run. Add an XLL marker in [conftest.py](tests/conftest.py) with those tests.

For each completed task, record changed files, command lines, architecture, pass/fail/skip counts and
artifact paths. Check that both host builds were exercised, no owned test process remains and any
pre-existing process or shared session still works. Record live Excel findings against the corresponding
SdRtd scenario. Leave unsupported or unrun observations explicit.

## Completion record

The line links in the tasks above refer to the baseline, `7bd5486`.

### P0, 2026-12-29

Suite after the changes, x64 and x86 hosts (Release) and TestApp (Debug): 127 passed, 0 failed,
0 skipped, not counting the real Excel case. No owned process was left. An Excel that was already open
was not affected.

| Task | Changed | Tests | Remaining gaps |
| --- | --- | --- | --- |
| AW-01 | `uia.cpp`, `cli.py`, `mcp_server.py`, TestApp controls | `test_clients.py`, `test_ui_actions.py` | None known. Both walks counted one node too many; the root is now charged to the budget, and `truncated` is set only if something was left out. |
| AW-02 | same | same | None known. |
| AW-03 | `uia.cpp`, `uia.h`, `host.cpp` | `test_ui_actions.py` | A UIA call cannot be cancelled: after `ui_timeout` the action may still happen, and the message says so. `ui_busy` now guarantees that the call was not started. |
| AW-04 | `host.cpp`, `host.py`, `core.py`, `winutil.py` | `test_lifecycle.py` | A failing `EndSession` is covered by a test double only; no real failure was provoked. With `child_processes`, only the current process is observed. |
| AW-05 | `excel_open_test.cpp`, `fake_excel_host.py` | `test_excel_open.py` | All outcomes are covered with the fake host. With the real Excel, one at a time, strict mode passed 45 of 46 runs on 2026-12-31; the other timed out typing into the file dialog while memory was short. On 2026-12-29 it had passed only 3 of 6: twice Excel closed its windows but stayed running, which also happened once in 4 runs without a debugger, and once `dbghost.exe` ended early with no crash record. Neither recurred in the 46 runs. Both causes are unknown; the test now reports the host's exit code. With two Excels at once, the press on the file dialog's Open button was sometimes lost. |
| AW-06 | `core.py`, `daemon.py`, clients | `test_lifecycle.py`, `test_integration.py` | None known. |
| AW-07 | `cli.py`, `README.md` | `test_clients.py`, `test_integration.py` | None known. |

Found on the way and fixed: `launch` with environment overrides (`--env`, `env=`) always failed with
`0x80004001 Not implemented`, because the engine rejects `CREATE_UNICODE_ENVIRONMENT`.
`test_lifecycle.py` now covers it on both hosts.
