"""Stands in for dbghost.exe and Excel in the C++ Excel test: python fake_excel_host.py SCENARIO

Speaks dbghost's JSON-lines protocol and plays the start screen, the file dialog and the workbook.
SCENARIO decides what happens at the end. The window is real (but hidden), so the test's posted close
message can be checked.
"""

import ctypes
import json
import sys
from ctypes import wintypes

user32 = ctypes.WinDLL("user32")
user32.CreateWindowExW.restype = wintypes.HWND
user32.CreateWindowExW.argtypes = (wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                   wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID)
user32.PeekMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT,
                                wintypes.UINT)
WM_SYSCOMMAND, SC_CLOSE = 0x112, 0xF060

ENDINGS = {
    "clean": {"state": "break", "stop": {"reason": "exit_process", "exit_code": 0}},
    "nonzero_exit": {"state": "break", "stop": {"reason": "exit_process", "exit_code": 3}},
    "crash": {"state": "break", "stop": {"reason": "exception"}},
    "lingers": {"state": "running"},
    "dialog_stays": {"state": "running"},
    "wrong_cell": None,  # never gets as far as closing
    "host_dies": None,
}

scenario = sys.argv[1]
assert scenario in ENDINGS, scenario
hwnd = user32.CreateWindowExW(0, "STATIC", "fake Excel", 0, 0, 0, 0, 0, None, None, None, None)
main = {"hwnd": hex(hwnd), "class": "XLMAIN", "title": "Excel"}
windows = [main]
cells = {"A1": "awdbg-example-workbook", "D7": "0" if scenario == "wrong_cell" else "27.55"}


def close_was_posted():
    m = wintypes.MSG()
    return bool(user32.PeekMessageW(ctypes.byref(m), hwnd, WM_SYSCOMMAND, WM_SYSCOMMAND, 1)) and m.wParam == SC_CLOSE


def reply(method, p):
    global windows
    if method == "wait":
        if not close_was_posted():
            return {"state": "running"}
        if scenario == "host_dies":
            sys.exit(1)
        windows = [{"hwnd": "0x1", "class": "NUIDialog", "title": "Save?"}] if scenario == "dialog_stays" else []
        return ENDINGS[scenario]
    if method == "ui_windows":
        return {"windows": windows}
    if method == "ui_invoke":
        if p.get("name") == "Browse":
            windows = [main, {"hwnd": "0x2", "class": "#32770", "title": "Open"}]
        elif p.get("automation_id") == "1":
            main["title"] = "awdbg_example - Excel"
            windows = [main]
        return {"action": "invoke", "element": {"value": cells.get(p.get("automation_id"), "")}}
    if method == "ui_set_value":
        return {"ok": True, "element": {"value": p["text"]}}
    return {}


def send(message):
    print(json.dumps(message), flush=True)


sys.stdin.reconfigure(encoding="utf-8")
send({"event": "ready", "protocol": 1})
for line in sys.stdin:
    request = json.loads(line)
    result = reply(request["method"], request["params"])
    send({"id": request["id"], "result": result, "state": result.get("state", "running")})
