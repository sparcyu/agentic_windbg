// Debuggee for the agentic_windbg integration tests.
//   testapp loop [n]   call compute() n times (default 5), OutputDebugString each pass, exit with total & 0xff
//   testapp crash      write through a null pointer
//   testapp wait       print the pid and spin forever (for attach / break tests)
//   testapp throw      throw an unhandled C++ exception
//   testapp debugbreak __debugbreak()   loadlib a.dll [...]   gui = window + button (UI Automation)
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

struct Point {
    int x;
    int y;
};

volatile int g_counter = 0;

__declspec(noinline) int compute(int i, const Point* p) {
    int sum = i * 2 + p->x;
    if (i % 3 == 0) sum += p->y;
    return sum;
}

__declspec(noinline) void crash(int* ptr) {
    *ptr = 42;
}

__declspec(noinline) void worker_loop() {
    for (;;) {
        g_counter = g_counter + 1;
        Sleep(100);
    }
}

static int run_gui();  // gui mode (UI-automation window); defined at the end of the file

int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "loop";
    Point pt = {10, 20};
    if (!strcmp(mode, "loop")) {
        int iters = argc > 2 ? atoi(argv[2]) : 5;
        int total = 0;
        for (int i = 0; i < iters; i++) {
            total += compute(i, &pt);
            g_counter = g_counter + 1;
            char buf[64];
            sprintf_s(buf, "iteration %d total %d\n", i, total);
            OutputDebugStringA(buf);
            Sleep(20);
        }
        printf("total=%d\n", total);
        return total & 0xff;
    }
    if (!strcmp(mode, "crash")) {
        compute(1, &pt);
        crash(nullptr);
        return 0;
    }
    if (!strcmp(mode, "wait")) {
        printf("pid %lu waiting\n", GetCurrentProcessId());
        fflush(stdout);
        worker_loop();
    }
    if (!strcmp(mode, "throw")) {
        throw std::runtime_error("testapp: deliberate failure");
    }
    if (!strcmp(mode, "debugbreak")) {
        __debugbreak();
        return 1;
    }
    if (!strcmp(mode, "gui")) {
        return run_gui();
    }
    if (!strcmp(mode, "loadlib")) {
        for (int i = 2; i < argc; i++) {
            HMODULE h = LoadLibraryA(argv[i]);
            printf("%s -> %p\n", argv[i], (void*)h);
        }
        return 0;
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}

// --- gui mode: a minimal window for UI Automation tests ---------------------------------
// A top-level window titled "Agentic Test" with a single-line edit (control id 1001) and a
// push button captioned "Click Me" (control id 1002). Clicking the button reads the edit and
// sets the window title to "clicked:<edit text>" -- an effect an automation client can observe
// via ui_windows / ui_tree after ui_set_value + ui_invoke.
//
// Further controls: a drop-down list (1003) that expands and collapses, an edit that handles each
// character slowly (1004) so that posted input piles up, a "Remove" button (1005) that destroys
// that edit, and two labels with the same text.
enum { kEditId = 1001, kButtonId = 1002, kComboId = 1003, kSlowEditId = 1004, kRemoveId = 1005 };
static HWND g_edit = nullptr;
static HWND g_slow_edit = nullptr;
static WNDPROC g_edit_proc = nullptr;

static LRESULT CALLBACK SlowEditProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CHAR) Sleep(5);
    return CallWindowProcW(g_edit_proc, hwnd, msg, wp, lp);
}

static HWND add_child(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h,
                      int id) {
    return CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h, parent, (HMENU)(INT_PTR)id,
                           nullptr, nullptr);
}

static LRESULT CALLBACK TestWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        g_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                 WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 10, 10, 260, 24, hwnd,
                                 (HMENU)(INT_PTR)kEditId, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Click Me", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 10, 44, 100, 28, hwnd,
                        (HMENU)(INT_PTR)kButtonId, nullptr, nullptr);
        {
            HWND combo = add_child(hwnd, L"COMBOBOX", L"", CBS_DROPDOWNLIST, 10, 80, 120, 120, kComboId);
            SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"first");
            SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"second");
        }
        g_slow_edit = add_child(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL, 140, 80, 130, 24, kSlowEditId);
        g_edit_proc = (WNDPROC)SetWindowLongPtrW(g_slow_edit, GWLP_WNDPROC, (LONG_PTR)SlowEditProc);
        add_child(hwnd, L"BUTTON", L"Remove", BS_PUSHBUTTON, 140, 44, 100, 28, kRemoveId);
        add_child(hwnd, L"STATIC", L"Same Label", 0, 10, 112, 100, 20, -1);
        add_child(hwnd, L"STATIC", L"Same Label", 0, 140, 112, 100, 20, -1);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == kButtonId) {
            wchar_t text[512] = {};
            if (g_edit) GetWindowTextW(g_edit, text, ARRAYSIZE(text));
            wchar_t title[560];
            wsprintfW(title, L"clicked:%s", text);
            SetWindowTextW(hwnd, title);
            return 0;
        }
        if (LOWORD(wp) == kRemoveId && g_slow_edit) {
            DestroyWindow(g_slow_edit);
            g_slow_edit = nullptr;
            return 0;
        }
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int run_gui() {
    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = TestWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"AgenticTestWindow";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"Agentic Test", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                                CW_USEDEFAULT, 300, 190, nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 3;
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    printf("pid %lu gui ready\n", GetCurrentProcessId());
    fflush(stdout);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
