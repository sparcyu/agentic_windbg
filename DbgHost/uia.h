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
// Every UIA call runs on one dedicated COM (MTA) worker thread with a bounded wait. A UIA call
// that crosses into the target process blocks on the target's UI thread; while the target is
// stopped at a breakpoint that thread is frozen, so such a call would hang. The bounded wait
// turns that into a ui_timeout error instead of wedging the host's reader thread. Use the UIA
// methods while the target is RUNNING (or point them at another process).
#pragma once

#include <memory>
#include <string>

#include "common.h"  // json, RpcError

class UiaService {
  public:
    UiaService();
    ~UiaService();
    UiaService(const UiaService&) = delete;
    UiaService& operator=(const UiaService&) = delete;

    // Run one UIA method. `method` is ui_windows / ui_tree / ui_invoke / ui_set_value.
    // `default_pid` scopes window lookups to the debug target when the caller names no pid/hwnd
    // (0 = no default). Throws RpcError on failure (including ui_timeout).
    json call(const std::string& method, const json& params, unsigned long default_pid);

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
