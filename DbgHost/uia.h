// UI Automation service for dbghost.
//
// Lets an agent read and drive the target's GUI (list windows, dump a window's control tree,
// click a button, type into an edit box) the way the standalone Resmon.cpp sample does, but
// as JSON-RPC methods: ui_windows, ui_tree, ui_invoke, ui_set_value, ui_walk_find,
// ui_post_chars.
//
// ui_walk_find walks the RAW view tree to locate an element by name/automation_id (condition
// searches cannot reach some actionable elements) and performs an action verb on it.
// ui_post_chars posts WM_CHAR messages (optionally a posted Enter) into a located control's
// native window handle - the dialog-completion primitive for genuine Win32 edits.
//
// Every UIA call runs on one dedicated COM (MTA) worker thread, one at a time, and is answered
// through a callback: submit() never blocks. A UIA call that crosses into the target process waits
// for the target's UI thread; while the target is stopped at a breakpoint that thread is frozen.
// Such a call is answered with ui_timeout when its time is up, and calls queued behind it with
// ui_busy (not started). Use the UIA methods while the target is RUNNING (or point them at another
// process).
#pragma once

#include <functional>
#include <memory>
#include <string>

#include "common.h"  // json, RpcError

class UiaService {
  public:
    // Exactly one of the two is set. Called once per submit(), from any thread; must not call back
    // into the service.
    using Reply = std::function<void(const json* result, const RpcError* error)>;

    UiaService();
    ~UiaService();
    UiaService(const UiaService&) = delete;
    UiaService& operator=(const UiaService&) = delete;

    // Start one UIA method (ui_windows, ui_tree, ...). `default_pid` scopes window lookups to the
    // debug target when the caller names no pid/hwnd (0 = no default). params.timeout_ms: default
    // 8000, at least 500.
    void submit(const std::string& method, const json& params, unsigned long default_pid, Reply reply);

    // Answer everything outstanding with session_ended and accept no more. Returns false if a UIA
    // call is still blocked on the worker thread.
    bool stop();

  private:
    struct State;
    std::shared_ptr<State> state_;
};
