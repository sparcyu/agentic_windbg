// dbghost engine: owns the DbgEng client on the main thread, serves JSON requests.
//
// Threading model
//   main thread    : creates the DbgEng client and makes every DbgEng call (DbgEng
//                    clients are thread-affine). Runs engine_loop().
//   reader thread  : reads stdin lines, queues requests. For "break" it also calls
//                    IDebugControl::SetInterrupt, which DbgEng allows from any thread.
//   watchdog thread: interrupts commands that run past their timeout_ms.

#include "host.h"

#include <winternl.h>
#include <tlhelp32.h>

#include "uia.h"

#include <regex>

#include <cstdio>
#include <thread>

#if defined(_M_ARM64)
#define DBGHOST_ARCH L"arm64"
#elif defined(_M_X64)
#define DBGHOST_ARCH L"x64"
#else
#define DBGHOST_ARCH L"x86"
#endif

#ifndef STACK_FRAME_TYPE_INLINE
#define STACK_FRAME_TYPE_INLINE 0x02
#endif
// From dbghelp.h (not included to keep the header surface small).
#ifndef SYMOPT_LOAD_LINES
#define SYMOPT_LOAD_LINES 0x00000010
#endif
#ifndef SYMOPT_FAIL_CRITICAL_ERRORS
#define SYMOPT_FAIL_CRITICAL_ERRORS 0x00000200
#endif
#ifndef SYMOPT_NO_PROMPTS
#define SYMOPT_NO_PROMPTS 0x00080000
#endif

namespace {

constexpr int64_t kDefaultExecTimeoutMs = 60000;
constexpr int64_t kDefaultRunWaitMs = 10000;
constexpr int64_t kDefaultStartWaitMs = 30000;
constexpr size_t kMaxEvents = 4000;
constexpr DWORD kTargetExitWaitMs = 5000;  // for a terminated target's process object to be signaled

bool valid_end_action(const std::string& a) { return a == "auto" || a == "detach" || a == "terminate"; }

// What became of the target process, read from the process itself rather than from the engine.
json observe_process(ULONG pid, HANDLE process, DWORD open_error, DWORD wait_ms) {
    json t = {{"pid", pid}};
    if (!process) {
        t["outcome"] = "unverified";
        t["reason"] = "could not open the process: " + hr_text(HRESULT_FROM_WIN32(open_error));
        return t;
    }
    DWORD w = WaitForSingleObject(process, wait_ms), code = 0;
    t["outcome"] = w == WAIT_OBJECT_0 ? "exited" : w == WAIT_TIMEOUT ? "running" : "unverified";
    if (w == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code)) t["exit_code"] = code;
    return t;
}

const char* exception_name(ULONG code) {
    switch (code) {
        case 0x80000003: return "BREAKPOINT";
        case 0x80000004: return "SINGLE_STEP";
        case 0x80000002: return "DATATYPE_MISALIGNMENT";
        case 0x4000001F: return "WX86_BREAKPOINT";
        case 0x40010006: return "DBG_PRINTEXCEPTION_C";
        case 0x4001000A: return "DBG_PRINTEXCEPTION_WIDE_C";
        case 0x406D1388: return "MS_VC_SET_THREAD_NAME";
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC0000006: return "IN_PAGE_ERROR";
        case 0xC0000008: return "INVALID_HANDLE";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC0000025: return "NONCONTINUABLE_EXCEPTION";
        case 0xC0000026: return "INVALID_DISPOSITION";
        case 0xC000008C: return "ARRAY_BOUNDS_EXCEEDED";
        case 0xC000008D: return "FLOAT_DENORMAL_OPERAND";
        case 0xC000008E: return "FLOAT_DIVIDE_BY_ZERO";
        case 0xC0000090: return "FLOAT_INVALID_OPERATION";
        case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
        case 0xC0000095: return "INTEGER_OVERFLOW";
        case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000135: return "DLL_NOT_FOUND";
        case 0xC0000142: return "DLL_INIT_FAILED";
        case 0xC0000194: return "POSSIBLE_DEADLOCK";
        case 0xC0000374: return "HEAP_CORRUPTION";
        case 0xC0000409: return "STACK_BUFFER_OVERRUN";
        case 0xC0000420: return "ASSERTION_FAILURE";
        case 0xC0000602: return "FAIL_FAST_EXCEPTION";
        case 0xE06D7363: return "CPP_EH_EXCEPTION";
        case 0xE0434352: return "CLR_EXCEPTION";
        case 0xE0434F4D: return "CLR_EXCEPTION_V2";
        default: return nullptr;
    }
}

json exception_json(const EXCEPTION_RECORD64& r, bool first_chance) {
    char code[16];
    snprintf(code, sizeof code, "0x%08lx", (unsigned long)r.ExceptionCode);
    json j = {{"code", code}, {"address", hex(r.ExceptionAddress)}, {"first_chance", first_chance}};
    if (const char* n = exception_name(r.ExceptionCode)) j["name"] = n;
    ULONG np = r.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS ? EXCEPTION_MAXIMUM_PARAMETERS : r.NumberParameters;
    if (np) {
        json params = json::array();
        for (ULONG i = 0; i < np; i++) params.push_back(hex(r.ExceptionInformation[i]));
        j["parameters"] = params;
    }
    if ((r.ExceptionCode == 0xC0000005 || r.ExceptionCode == 0xC0000006) && np >= 2) {
        ULONG64 kind = r.ExceptionInformation[0];
        j["access"] = kind == 0 ? "read" : kind == 1 ? "write" : kind == 8 ? "execute" : "unknown";
        j["target_address"] = hex(r.ExceptionInformation[1]);
    }
    return j;
}

std::string fmt_value(const DEBUG_VALUE& v) {
    char b[128];
    auto bytes = [](const UCHAR* p, size_t n) {
        std::string s = "0x";
        char t[4];
        for (size_t i = n; i-- > 0;) {
            snprintf(t, sizeof t, "%02x", p[i]);
            s += t;
        }
        return s;
    };
    switch (v.Type) {
        case DEBUG_VALUE_INT8: return hex(v.I8);
        case DEBUG_VALUE_INT16: return hex(v.I16);
        case DEBUG_VALUE_INT32: return hex(v.I32);
        case DEBUG_VALUE_INT64: return hex(v.I64);
        case DEBUG_VALUE_FLOAT32: snprintf(b, sizeof b, "%.9g", v.F32); return b;
        case DEBUG_VALUE_FLOAT64: snprintf(b, sizeof b, "%.17g", v.F64); return b;
        case DEBUG_VALUE_FLOAT80: return bytes(v.F80Bytes, 10);
        case DEBUG_VALUE_FLOAT82: return bytes(v.F82Bytes, 11);
        case DEBUG_VALUE_FLOAT128: return bytes(v.F128Bytes, 16);
        case DEBUG_VALUE_VECTOR64: return bytes(v.VI8, 8);
        case DEBUG_VALUE_VECTOR128: return bytes(v.VI8, 16);
        default: return "?";
    }
}

const char* value_type_name(ULONG t) {
    switch (t) {
        case DEBUG_VALUE_INT8: return "int8";
        case DEBUG_VALUE_INT16: return "int16";
        case DEBUG_VALUE_INT32: return "int32";
        case DEBUG_VALUE_INT64: return "int64";
        case DEBUG_VALUE_FLOAT32: return "float32";
        case DEBUG_VALUE_FLOAT64: return "float64";
        case DEBUG_VALUE_FLOAT80: return "float80";
        case DEBUG_VALUE_FLOAT82: return "float82";
        case DEBUG_VALUE_FLOAT128: return "float128";
        case DEBUG_VALUE_VECTOR64: return "vector64";
        case DEBUG_VALUE_VECTOR128: return "vector128";
        default: return "unknown";
    }
}

bool value_is_int(const DEBUG_VALUE& v, uint64_t* out) {
    switch (v.Type) {
        case DEBUG_VALUE_INT8: *out = v.I8; return true;
        case DEBUG_VALUE_INT16: *out = v.I16; return true;
        case DEBUG_VALUE_INT32: *out = v.I32; return true;
        case DEBUG_VALUE_INT64: *out = v.I64; return true;
        default: return false;
    }
}

const char* symtype_name(ULONG t) {
    switch (t) {
        case DEBUG_SYMTYPE_NONE: return "none";
        case DEBUG_SYMTYPE_COFF: return "coff";
        case DEBUG_SYMTYPE_CODEVIEW: return "codeview";
        case DEBUG_SYMTYPE_PDB: return "pdb";
        case DEBUG_SYMTYPE_EXPORT: return "export";
        case DEBUG_SYMTYPE_DEFERRED: return "deferred";
        case DEBUG_SYMTYPE_SYM: return "sym";
        case DEBUG_SYMTYPE_DIA: return "pdb";
        default: return "unknown";
    }
}

std::string thread_description(ULONG tid) {
    using Fn = HRESULT(WINAPI*)(HANDLE, PWSTR*);
    static Fn fn = (Fn)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetThreadDescription");
    if (!fn) return {};
    HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!h) return {};
    std::string r;
    PWSTR d = nullptr;
    if (SUCCEEDED(fn(h, &d)) && d) {
        r = to_utf8(d);
        LocalFree(d);
    }
    CloseHandle(h);
    return r;
}

// Drops engine chatter that is never useful to an agent.
std::string strip_noise(const std::string& text) {
    static const char* drop_contains[] = {
        "*** WARNING: Unable to verify checksum for",
    };
    std::string out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        size_t end = nl == std::string::npos ? text.size() : nl + 1;
        std::string line = text.substr(pos, end - pos);
        bool drop = false;
        for (const char* d : drop_contains)
            if (line.find(d) != std::string::npos) drop = true;
        if (!drop) out += line;
        pos = end;
    }
    return out;
}

// DbgEng owns the debug object handle (it is not the thread's TEB debug object), so
// DebugSetProcessKillOnExit does not reach it. Find every DebugObject handle in this process
// and set its kill-on-close flag directly. Returns how many were updated.
int set_debug_objects_kill_on_close(bool kill) {
    using NtQIP = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using NtQO = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    using NtSIDO = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qip = (NtQIP)GetProcAddress(ntdll, "NtQueryInformationProcess");
    auto qo = (NtQO)GetProcAddress(ntdll, "NtQueryObject");
    auto sido = (NtSIDO)GetProcAddress(ntdll, "NtSetInformationDebugObject");
    if (!qip || !qo || !sido) return -1;

    struct Entry {
        HANDLE HandleValue;
        ULONG_PTR HandleCount;
        ULONG_PTR PointerCount;
        ULONG GrantedAccess;
        ULONG ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct Snapshot {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        Entry Handles[1];
    };
    constexpr ULONG kProcessHandleInformation = 51;
    constexpr LONG kInfoLengthMismatch = (LONG)0xC0000004;
    std::vector<BYTE> buf(64 * 1024);
    LONG st;
    for (int i = 0; i < 8; i++) {
        ULONG need = 0;
        st = qip(GetCurrentProcess(), kProcessHandleInformation, buf.data(), (ULONG)buf.size(), &need);
        if (st != kInfoLengthMismatch) break;
        buf.resize(std::max<size_t>(need + 4096, buf.size() * 2));
    }
    if (st < 0) return -1;
    auto* snap = reinterpret_cast<Snapshot*>(buf.data());
    int updated = 0;
    std::vector<BYTE> tbuf(1024);
    for (ULONG_PTR i = 0; i < snap->NumberOfHandles; i++) {
        HANDLE h = snap->Handles[i].HandleValue;
        ULONG len = 0;
        if (qo(h, 2 /*ObjectTypeInformation*/, tbuf.data(), (ULONG)tbuf.size(), &len) < 0) continue;
        auto* ti = reinterpret_cast<PUBLIC_OBJECT_TYPE_INFORMATION*>(tbuf.data());
        std::wstring type(ti->TypeName.Buffer, ti->TypeName.Length / sizeof(wchar_t));
        if (type != L"DebugObject") continue;
        ULONG flags = kill ? 1 : 0;  // DEBUG_KILL_ON_CLOSE
        if (sido(h, 1 /*DebugObjectKillProcessOnExitInformation*/, &flags, sizeof flags, nullptr) >= 0) updated++;
    }
    return updated;
}

// "x86", "x64", "arm64" or "" for the process's own architecture (not the OS's).
std::string process_arch(DWORD pid) {
    auto name = [](USHORT m) -> std::string {
        switch (m) {
            case IMAGE_FILE_MACHINE_I386: return "x86";
            case IMAGE_FILE_MACHINE_AMD64: return "x64";
            case IMAGE_FILE_MACHINE_ARM64: return "arm64";
            case IMAGE_FILE_MACHINE_ARMNT: return "arm";
            default: return "";
        }
    };
    using Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    static Fn wow2 = (Fn)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return "";
    std::string arch;
    USHORT proc = 0, native = 0;
    if (wow2 && wow2(h, &proc, &native)) {
        arch = name(proc != IMAGE_FILE_MACHINE_UNKNOWN ? proc : native);
    } else {
        BOOL wow = FALSE;
        if (IsWow64Process(h, &wow)) arch = wow ? "x86" : (sizeof(void*) == 8 ? "x64" : "x86");
    }
    CloseHandle(h);
    return arch;
}

std::string process_command_line(DWORD pid) {
    using NtQIP = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto qip = (NtQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    if (!qip) return {};
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    std::vector<BYTE> buf(8192);
    ULONG need = 0;
    LONG st = qip(h, 60 /*ProcessCommandLineInformation*/, buf.data(), (ULONG)buf.size(), &need);
    if (st < 0 && need > buf.size() && need < (1u << 20)) {
        buf.resize(need);
        st = qip(h, 60, buf.data(), (ULONG)buf.size(), &need);
    }
    CloseHandle(h);
    if (st < 0) return {};
    auto* us = reinterpret_cast<UNICODE_STRING*>(buf.data());
    if (!us->Buffer || !us->Length) return {};
    std::string out = to_utf8(std::wstring(us->Buffer, us->Length / sizeof(wchar_t)));
    if (out.size() > 1000) out = out.substr(0, 1000) + "...";
    return out;
}

struct CiLess {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    }
};

std::vector<wchar_t> build_environment(const json& overrides) {
    std::map<std::wstring, std::wstring, CiLess> vars;
    if (LPWCH env = GetEnvironmentStringsW()) {
        for (LPWCH p = env; *p; p += wcslen(p) + 1) {
            std::wstring kv = p;
            size_t eq = kv.find(L'=', 1);
            if (eq == std::wstring::npos) continue;
            vars[kv.substr(0, eq)] = kv.substr(eq + 1);
        }
        FreeEnvironmentStringsW(env);
    }
    for (auto& [k, v] : overrides.items()) {
        if (v.is_null())
            vars.erase(to_wide(k));
        else
            vars[to_wide(k)] = to_wide(v.is_string() ? v.get<std::string>() : v.dump());
    }
    std::vector<wchar_t> blk;
    for (auto& [k, v] : vars) {
        blk.insert(blk.end(), k.begin(), k.end());
        blk.push_back(L'=');
        blk.insert(blk.end(), v.begin(), v.end());
        blk.push_back(0);
    }
    blk.push_back(0);
    return blk;
}

std::string file_version(const std::wstring& path) {
    DWORD dummy = 0;
    DWORD n = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!n) return {};
    std::vector<BYTE> buf(n);
    if (!GetFileVersionInfoW(path.c_str(), 0, n, buf.data())) return {};
    VS_FIXEDFILEINFO* fi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", (void**)&fi, &len) || !fi) return {};
    char b[64];
    snprintf(b, sizeof b, "%u.%u.%u.%u", HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS),
             HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
    return b;
}

// Switches the engine's current thread for the lifetime of the object.
struct ThreadScope {
    IDebugSystemObjects4* sys;
    ULONG saved = 0;
    bool active = false;
    ThreadScope(IDebugSystemObjects4* s, ULONG target, bool doit) : sys(s) {
        if (!doit) return;
        if (FAILED(sys->GetCurrentThreadId(&saved))) return;
        if (saved == target) return;
        CHK(sys->SetCurrentThreadId(target), "switch to thread " + std::to_string(target));
        active = true;
    }
    ~ThreadScope() {
        if (active) sys->SetCurrentThreadId(saved);
    }
};

ULONG cb_tid(Host* h) {
    ULONG t = 0;
    if (h->sysobj()) h->sysobj()->GetCurrentThreadSystemId(&t);
    return t;
}

}  // namespace

// ---------------------------------------------------------------------------
// Callbacks

STDMETHODIMP OutputCallbacks::QueryInterface(REFIID iid, PVOID* out) {
    *out = nullptr;
    if (IsEqualIID(iid, __uuidof(IUnknown)) || IsEqualIID(iid, __uuidof(IDebugOutputCallbacksWide))) {
        *out = static_cast<IDebugOutputCallbacksWide*>(this);
        return S_OK;
    }
    return E_NOINTERFACE;
}

STDMETHODIMP OutputCallbacks::Output(ULONG mask, PCWSTR text) {
    h_->on_output(mask, text);
    return S_OK;
}

STDMETHODIMP EventCallbacks::GetInterestMask(PULONG mask) {
    *mask = DEBUG_EVENT_BREAKPOINT | DEBUG_EVENT_EXCEPTION | DEBUG_EVENT_CREATE_THREAD |
            DEBUG_EVENT_EXIT_THREAD | DEBUG_EVENT_CREATE_PROCESS | DEBUG_EVENT_EXIT_PROCESS |
            DEBUG_EVENT_LOAD_MODULE | DEBUG_EVENT_UNLOAD_MODULE | DEBUG_EVENT_SYSTEM_ERROR;
    return S_OK;
}

STDMETHODIMP EventCallbacks::Breakpoint(PDEBUG_BREAKPOINT2 bp) {
    ULONG id = 0;
    ULONG64 off = 0;
    ULONG type = 0, proc = 0;
    bp->GetId(&id);
    bp->GetOffset(&off);
    bp->GetType(&type, &proc);
    h_->on_breakpoint_hit(id);
    json d = {{"id", id}, {"address", hex(off)}, {"tid", cb_tid(h_)}};
    if (type == DEBUG_BREAKPOINT_DATA) d["data"] = true;
    h_->on_event("breakpoint", d);
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::Exception(PEXCEPTION_RECORD64 rec, ULONG first_chance) {
    json d = exception_json(*rec, first_chance != 0);
    d["tid"] = cb_tid(h_);
    h_->on_event("exception", d);
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::CreateThread(ULONG64, ULONG64, ULONG64 start_offset) {
    h_->on_event("create_thread", {{"tid", cb_tid(h_)}, {"start", hex(start_offset)}});
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::ExitThread(ULONG exit_code) {
    h_->on_event("exit_thread", {{"tid", cb_tid(h_)}, {"exit_code", exit_code}});
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::CreateProcess(ULONG64, ULONG64, ULONG64 base, ULONG size, PCWSTR module_name,
                                           PCWSTR image_name, ULONG, ULONG, ULONG64, ULONG64, ULONG64) {
    h_->on_event("create_process", {{"module", to_utf8(module_name)},
                                    {"image", to_utf8(image_name)},
                                    {"base", hex(base)},
                                    {"size", size}});
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::ExitProcess(ULONG exit_code) {
    h_->on_event("exit_process", {{"exit_code", exit_code}});
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::LoadModule(ULONG64, ULONG64 base, ULONG size, PCWSTR module_name,
                                        PCWSTR image_name, ULONG, ULONG) {
    std::string mod = to_utf8(module_name), img = to_utf8(image_name);
    h_->on_event("load_module", {{"module", mod}, {"image", img}, {"base", hex(base)}, {"size", size}});
    return h_->on_module_load(mod, img, base);
}

STDMETHODIMP EventCallbacks::UnloadModule(PCWSTR image_base_name, ULONG64 base) {
    h_->on_event("unload_module", {{"image", to_utf8(image_base_name)}, {"base", hex(base)}});
    return DEBUG_STATUS_NO_CHANGE;
}

STDMETHODIMP EventCallbacks::SystemError(ULONG error, ULONG level) {
    h_->on_event("system_error", {{"error", error}, {"level", level}});
    return DEBUG_STATUS_NO_CHANGE;
}

// ---------------------------------------------------------------------------
// Host: setup

Host::Host() : out_cb_(this), ev_cb_(this), uia_(std::make_unique<UiaService>()) {}
Host::~Host() = default;

static void reader_loop(Host* host, HANDLE in) {
    std::string buf;
    std::vector<char> chunk(1 << 16);
    DWORD n = 0;
    while (ReadFile(in, chunk.data(), (DWORD)chunk.size(), &n, nullptr) && n > 0) {
        buf.append(chunk.data(), n);
        size_t pos;
        while ((pos = buf.find('\n')) != std::string::npos) {
            std::string line = trim(buf.substr(0, pos));
            buf.erase(0, pos + 1);
            if (line.empty()) continue;
            json msg;
            try {
                msg = json::parse(line);
            } catch (const std::exception& e) {
                host->write_message({{"id", nullptr},
                                     {"error", {{"code", "parse_error"}, {"message", e.what()}}}});
                continue;
            }
            if (!msg.is_object()) {
                host->write_message({{"id", nullptr},
                                     {"error", {{"code", "parse_error"}, {"message", "expected a JSON object"}}}});
                continue;
            }
            Request r;
            r.id = msg.contains("id") ? msg["id"] : json();
            r.method = msg.value("method", std::string());
            r.params = msg.contains("params") && msg["params"].is_object() ? msg["params"] : json::object();
            host->route(std::move(r));
        }
    }
    Request r;
    r.method = "shutdown";
    r.params = {{"internal", true}};
    host->route(std::move(r));
}

int Host::run(int argc, wchar_t** argv) {
    std::wstring dir;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--dbgeng-dir" && i + 1 < argc) {
            dir = argv[++i];
        } else if (a == L"--allow-shell") {
            allow_shell_ = true;
        } else if (a == L"--version") {
            printf("dbghost %s (protocol %d)\n", DBGHOST_VERSION, DBGHOST_PROTOCOL);
            return 0;
        } else {
            printf(
                "dbghost %s - agent-friendly DbgEng host speaking line-delimited JSON on stdio.\n"
                "usage: dbghost [--dbgeng-dir DIR] [--allow-shell]\n"
                "  --dbgeng-dir DIR  folder containing dbgeng.dll (default: Windows Kits Debuggers)\n"
                "  --allow-shell     permit the .shell command (blocked by default)\n",
                DBGHOST_VERSION);
            return a == L"--help" || a == L"-h" ? 0 : 1;
        }
    }

    // Keep the real stdout for the protocol and point the CRT's stdout at NUL so that
    // nothing else can corrupt the JSON stream.
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_OUTPUT_HANDLE), GetCurrentProcess(), &out_, 0,
                    FALSE, DUPLICATE_SAME_ACCESS);
    FILE* dummy = nullptr;
    freopen_s(&dummy, "NUL", "w", stdout);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                             nullptr);
    if (nul != INVALID_HANDLE_VALUE) SetStdHandle(STD_OUTPUT_HANDLE, nul);

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    std::string err;
    if (!load_engine(dir, err)) {
        write_message({{"event", "fatal"}, {"error", err}});
        log_line("fatal: %s", err.c_str());
        return 2;
    }
    register_handlers();
    write_message({{"event", "ready"},
                   {"version", DBGHOST_VERSION},
                   {"protocol", DBGHOST_PROTOCOL},
                   {"pid", GetCurrentProcessId()},
                   {"arch", to_utf8(DBGHOST_ARCH)},
                   {"dbgeng_dir", to_utf8(dbgeng_dir_)},
                   {"dbgeng_version", dbgeng_version_}});

    std::thread reader(reader_loop, this, in);
    reader.detach();
    std::thread watchdog([this] { watchdog_loop(); });

    engine_loop();

    quit_ = true;
    watchdog.join();
    if (client_) {
        client_->SetOutputCallbacksWide(nullptr);
        client_->SetEventCallbacksWide(nullptr);
    }
    if (data_) data_->Release();
    if (regs_) regs_->Release();
    if (sys_) sys_->Release();
    if (symbols_) symbols_->Release();
    if (control_) control_->Release();
    if (client_) client_->Release();
    // A UI Automation call blocked in another process cannot be cancelled, and unloading DLLs under
    // it could hang. Every request has been answered, so just end.
    if (!uia_->stop()) TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

bool Host::load_engine(const std::wstring& dir_override, std::string& err) {
    std::vector<std::wstring> candidates;
    if (!dir_override.empty()) candidates.push_back(dir_override);
    wchar_t buf[MAX_PATH * 2];
    if (DWORD n = GetEnvironmentVariableW(L"AGENTIC_WINDBG_DBGENG_DIR", buf, ARRAYSIZE(buf)); n && n < ARRAYSIZE(buf))
        candidates.push_back(buf);
    for (DWORD view : {(DWORD)RRF_SUBKEY_WOW6432KEY, (DWORD)RRF_SUBKEY_WOW6464KEY}) {
        DWORD cb = sizeof buf;
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots", L"KitsRoot10",
                         RRF_RT_REG_SZ | view, nullptr, buf, &cb) == ERROR_SUCCESS) {
            std::wstring root = buf;
            if (!root.empty() && root.back() != L'\\') root += L'\\';
            candidates.push_back(root + L"Debuggers\\" DBGHOST_ARCH);
        }
    }
    candidates.push_back(L"C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\" DBGHOST_ARCH);

    for (auto& d : candidates) {
        std::wstring path = d + L"\\dbgeng.dll";
        if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        // LOAD_WITH_ALTERED_SEARCH_PATH makes dbghelp.dll/dbgmodel.dll/symsrv.dll resolve
        // from the same Debuggers folder instead of System32.
        dbgeng_ = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (dbgeng_) {
            dbgeng_dir_ = d;
            dbgeng_version_ = file_version(path);
            break;
        }
    }
    if (!dbgeng_) {
        dbgeng_ = LoadLibraryExW(L"dbgeng.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dbgeng_) {
            err = "could not load dbgeng.dll (install Debugging Tools for Windows or pass --dbgeng-dir)";
            return false;
        }
        dbgeng_dir_ = L"(system32)";
        wchar_t p[MAX_PATH];
        GetModuleFileNameW(dbgeng_, p, MAX_PATH);
        dbgeng_version_ = file_version(p);
        log_line("warning: using System32 dbgeng.dll; symbol server and extensions may be limited");
    }

    using DebugCreateFn = HRESULT(STDAPICALLTYPE*)(REFIID, PVOID*);
    auto create = (DebugCreateFn)GetProcAddress(dbgeng_, "DebugCreate");
    if (!create) {
        err = "dbgeng.dll has no DebugCreate export";
        return false;
    }
    HRESULT hr = create(__uuidof(IDebugClient5), (void**)&client_);
    if (FAILED(hr)) {
        err = "DebugCreate(IDebugClient5) failed: " + hr_text(hr);
        return false;
    }
    struct {
        REFIID iid;
        void** out;
        const char* name;
    } qi[] = {
        {__uuidof(IDebugControl5), (void**)&control_, "IDebugControl5"},
        {__uuidof(IDebugSymbols5), (void**)&symbols_, "IDebugSymbols5"},
        {__uuidof(IDebugSystemObjects4), (void**)&sys_, "IDebugSystemObjects4"},
        {__uuidof(IDebugRegisters2), (void**)&regs_, "IDebugRegisters2"},
        {__uuidof(IDebugDataSpaces4), (void**)&data_, "IDebugDataSpaces4"},
    };
    for (auto& q : qi) {
        hr = client_->QueryInterface(q.iid, q.out);
        if (FAILED(hr)) {
            err = std::string("dbgeng does not provide ") + q.name + ": " + hr_text(hr);
            return false;
        }
    }
    client_->SetOutputCallbacksWide(&out_cb_);
    client_->SetEventCallbacksWide(&ev_cb_);
    client_->SetOutputMask(DEBUG_OUTPUT_NORMAL | DEBUG_OUTPUT_ERROR | DEBUG_OUTPUT_WARNING | DEBUG_OUTPUT_DEBUGGEE);
    ULONG opts = DEBUG_ENGOPT_INITIAL_BREAK | DEBUG_ENGOPT_FINAL_BREAK;
    if (!allow_shell_) opts |= DEBUG_ENGOPT_DISALLOW_SHELL_COMMANDS;
    control_->AddEngineOptions(opts);
    symbols_->AddSymbolOptions(SYMOPT_LOAD_LINES | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS);
    return true;
}

void Host::apply_session_defaults(const json& p) {
    std::string sympath = p.value("symbol_path", std::string());
    if (sympath.empty()) {
        wchar_t env[4096];
        if (!GetEnvironmentVariableW(L"_NT_SYMBOL_PATH", env, ARRAYSIZE(env))) {
            wchar_t local[MAX_PATH];
            std::wstring cache = L"C:\\symbols";
            if (GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH))
                cache = std::wstring(local) + L"\\agentic_windbg\\symbols";
            sympath = "srv*" + to_utf8(cache) + "*https://msdl.microsoft.com/download/symbols";
        }
    }
    if (!sympath.empty()) symbols_->SetSymbolPathWide(to_wide(sympath).c_str());
    std::string srcpath = p.value("source_path", std::string());
    if (!srcpath.empty()) symbols_->SetSourcePathWide(to_wide(srcpath).c_str());
    if (!session_configured_) {
        // Register dumps on every stop are noise for agents; registers() returns them on demand.
        control_->ExecuteWide(DEBUG_OUTCTL_IGNORE, L".prompt_allow -reg", DEBUG_EXECUTE_NOT_LOGGED);
        session_configured_ = true;
    }
}

void Host::register_handlers() {
    auto bind = [this](HandlerResult (Host::*fn)(const json&)) {
        return [this, fn](const json& p) { return (this->*fn)(p); };
    };
    handlers_ = {
        {"hello", bind(&Host::h_hello)},
        {"launch", bind(&Host::h_launch)},
        {"attach", bind(&Host::h_attach)},
        {"list_processes", bind(&Host::h_list_processes)},
        {"status", bind(&Host::h_status)},
        {"go", bind(&Host::h_go)},
        {"step", bind(&Host::h_step)},
        {"run_to", bind(&Host::h_run_to)},
        {"exec", bind(&Host::h_exec)},
        {"stack", bind(&Host::h_stack)},
        {"threads", bind(&Host::h_threads)},
        {"modules", bind(&Host::h_modules)},
        {"registers", bind(&Host::h_registers)},
        {"locals", bind(&Host::h_locals)},
        {"read_memory", bind(&Host::h_read_memory)},
        {"disassemble", bind(&Host::h_disassemble)},
        {"evaluate", bind(&Host::h_evaluate)},
        {"events", bind(&Host::h_events)},
        {"bp_set", bind(&Host::h_bp_set)},
        {"break_on_load", bind(&Host::h_break_on_load)},
        {"bp_list", bind(&Host::h_bp_list)},
        {"bp_remove", bind(&Host::h_bp_remove)},
        {"bp_enable", bind(&Host::h_bp_enable)},
        {"detach", bind(&Host::h_detach)},
        {"terminate", bind(&Host::h_terminate)},
        {"shutdown", bind(&Host::h_shutdown)},
    };
}

// ---------------------------------------------------------------------------
// Threads and protocol plumbing
//
// While the target runs, the engine thread sits in WaitForEvent(INFINITE) and only comes
// back for a real debug event (breakpoint, exception, exit, break-in). Leaving the wait any
// other way (finite timeout, DEBUG_INTERRUPT_EXIT) leaves a live user-mode target in a
// "break without a current thread" limbo, so we never do that. Requests that arrive while the
// target runs are answered by the reader thread from state guarded by state_mu_.

static const char* tstate_name(int s) {
    switch (s) {
        case TS_STARTING: return "running";
        case TS_RUNNING: return "running";
        case TS_BREAK: return "break";
        case TS_EXITED: return "exited";
        default: return "no_target";
    }
}

static bool ts_running(int s) { return s == TS_RUNNING || s == TS_STARTING; }

static bool trace_enabled() {
    static const bool t = GetEnvironmentVariableW(L"DBGHOST_TRACE", nullptr, 0) > 0;
    return t;
}

void Host::route(Request r) {
    r.seq = ++req_seq_;
    const std::string m = r.method;
    // UI Automation runs independently of the debug engine, on its own worker thread, in any
    // state. The reply comes from there, so this thread stays free for status, break and the rest.
    // While the target is stopped at a breakpoint its UI thread is frozen, so a call to the
    // target's own windows ends in ui_timeout.
    if (m.rfind("ui_", 0) == 0) {
        try {
            uia_->submit(m, r.params, target_pid_.load(), [this, id = r.id](const json* result, const RpcError* e) {
                if (e) respond_error(id, e->code, e->message, e->hr, {}, e->data);
                else respond(id, *result);
            });
        } catch (const std::exception& e) {  // a parameter of the wrong type
            respond_error(r.id, "bad_params", e.what());
        }
        return;
    }
    if (m == "shutdown") {  // check before the target is interrupted for it
        json action = r.params.value("action", json("auto"));
        if (!action.is_string() || !valid_end_action(action.get<std::string>()))
            return respond_error(r.id, "bad_params", "action must be auto, detach or terminate");
    }
    if (ts_running(tstate_.load())) {
        if (m == "break") {
            request_interrupt(true);
            if (!add_wait_if_running(r, 5000)) post(std::move(r));
            return;
        }
        if (m == "wait") {
            if (!add_wait_if_running(r, 10000)) post(std::move(r));
            return;
        }
        if (m == "status") return respond(r.id, running_status());
        if (m == "events") return respond(r.id, events_result(r.params));
        if (m == "hello") return respond(r.id, hello_info());
        if (m == "terminate") {
            // Kill it outright; the engine sees the exit event and then runs the queued request.
            if (ULONG pid = target_pid_.load()) {
                if (HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid)) {
                    TerminateProcess(h, 1);
                    CloseHandle(h);
                }
            }
            request_interrupt(true);
            post(std::move(r));
            return;
        }
        if (m == "detach" || m == "shutdown") {
            request_interrupt(true);  // break in first; the queued request runs at the stop
            post(std::move(r));
            return;
        }
        return respond_error(r.id, "target_running",
                             "the target is running; call wait (block until it stops) or break (interrupt it) "
                             "first. status and events work while it runs.");
    }
    if (m == "break") request_interrupt(true);  // also cancels a long-running command
    uint64_t seq = r.seq;
    post(std::move(r));
    // The engine may have resumed the target between our check and the post; then nothing
    // would pick the request up until the next stop. Take it back and answer it here.
    if (ts_running(tstate_.load()) && m != "detach" && m != "terminate" && m != "shutdown") {
        Request back;
        if (unpost(seq, &back)) route(std::move(back));
    }
}

void Host::post(Request r) {
    {
        std::lock_guard<std::mutex> g(q_mu_);
        queue_.push_back(std::move(r));
    }
    q_cv_.notify_one();
}

bool Host::unpost(uint64_t seq, Request* out) {
    std::lock_guard<std::mutex> g(q_mu_);
    for (auto it = queue_.begin(); it != queue_.end(); ++it) {
        if (it->seq == seq) {
            *out = std::move(*it);
            queue_.erase(it);
            return true;
        }
    }
    return false;
}

std::optional<Request> Host::pop_request() {
    std::lock_guard<std::mutex> g(q_mu_);
    if (queue_.empty()) return std::nullopt;
    Request r = std::move(queue_.front());
    queue_.pop_front();
    return r;
}

void Host::request_interrupt(bool active) {
    interrupt_requested_ = true;
    if (control_) control_->SetInterrupt(active ? DEBUG_INTERRUPT_ACTIVE : DEBUG_INTERRUPT_PASSIVE);
}

void Host::write_message(const json& msg) {
    std::string s = msg.dump(-1, ' ', false, json::error_handler_t::replace);
    s += '\n';
    std::lock_guard<std::mutex> g(out_mu_);
    const char* p = s.data();
    size_t left = s.size();
    while (left) {
        DWORD w = 0;
        if (!WriteFile(out_, p, (DWORD)(left > (1u << 20) ? (1u << 20) : left), &w, nullptr) || !w) break;
        p += w;
        left -= w;
    }
}

void Host::respond(const json& id, const json& result) {
    write_message({{"id", id}, {"result", result}, {"state", tstate_name(tstate_.load())}});
}

void Host::respond_error(const json& id, const std::string& code, const std::string& message, HRESULT hr,
                         const std::string& engine_output, const json& data) {
    json e = data.is_object() ? data : json::object();
    e["code"] = code;
    e["message"] = message;
    if (hr != S_OK) e["hr"] = hr_text(hr);
    if (!engine_output.empty()) e["engine_output"] = engine_output;
    write_message({{"id", id}, {"error", e}, {"state", tstate_name(tstate_.load())}});
}

void Host::watchdog_loop() {
    while (!quit_) {
        Sleep(25);
        int64_t d = exec_deadline_.load();
        if (d && now_ms() > d && exec_deadline_.compare_exchange_strong(d, 0)) {
            exec_timed_out_ = true;
            if (control_) control_->SetInterrupt(DEBUG_INTERRUPT_PASSIVE);
        }
        expire_waits();
    }
}

bool Host::add_wait_if_running(const Request& r, int64_t default_ms) {
    int64_t tmo = r.params.value("timeout_ms", default_ms);
    std::lock_guard<std::mutex> g(state_mu_);
    if (!ts_running(tstate_.load())) return false;
    if (tmo <= 0) {
        respond(r.id, {{"state", "running"}});
        return true;
    }
    PendingWait w;
    w.id = r.id;
    w.method = r.method;
    w.started = now_ms();
    w.deadline = w.started + tmo;
    w.base = json::object();
    waits_.push_back(std::move(w));
    return true;
}

void Host::expire_waits() {
    std::lock_guard<std::mutex> g(state_mu_);
    if (waits_.empty()) return;
    int64_t now = now_ms();
    for (auto it = waits_.begin(); it != waits_.end();) {
        if (now < it->deadline) {
            ++it;
            continue;
        }
        json res = it->base;
        res["state"] = "running";
        res["waited_ms"] = now - it->started;
        std::string out = it->output + async_.take();
        if (!out.empty() && !it->quiet) res["output"] = strip_noise(out);
        std::string dbo = debuggee_.take();
        if (!dbo.empty()) res["debuggee_output"] = dbo;
        json ev = event_summary_locked(ev_reported_);
        ev_reported_ = ev_seq_;
        if (!ev.is_null()) res["events"] = ev;
        res["hint"] = "Still running after the timeout. Call wait() to keep waiting, or break() to interrupt.";
        respond(it->id, res);
        it = waits_.erase(it);
    }
}

json Host::running_status() {
    std::lock_guard<std::mutex> g(state_mu_);
    json r = {{"state", "running"}};
    if (!target_cache_.is_null()) r["target"] = target_cache_;
    if (running_since_) r["running_ms"] = now_ms() - running_since_;
    if (!last_stop_.is_null()) r["last_stop"] = last_stop_;
    r["pending_events"] = ev_seq_ - ev_drained_;
    return r;
}

json Host::events_result(const json& p) {
    std::lock_guard<std::mutex> g(state_mu_);
    uint64_t since = p.value("since", ev_drained_);
    size_t max = p.value("max", (size_t)200);
    if (max < 1) max = 1;
    json arr = json::array();
    uint64_t last = since;
    size_t dropped = 0;
    if (!events_.empty() && events_.front().seq > since + 1) dropped = (size_t)(events_.front().seq - since - 1);
    for (auto& e : events_) {
        if (e.seq <= since) continue;
        if (arr.size() >= max) break;
        json j = e.data;
        j["type"] = e.type;
        j["seq"] = e.seq;
        arr.push_back(j);
        last = e.seq;
    }
    if (last > ev_drained_) ev_drained_ = last;
    json r = {{"events", arr}, {"next_since", last}, {"more", last < ev_seq_}};
    if (dropped) r["dropped"] = dropped;
    std::string out = strip_noise(async_.take());
    if (!out.empty()) r["output"] = out;
    std::string dbo = debuggee_.take();
    if (!dbo.empty()) r["debuggee_output"] = dbo;
    return r;
}

// ---------------------------------------------------------------------------
// Callbacks into Host (engine thread)

void Host::on_output(ULONG mask, PCWSTR text) {
    std::string s = to_utf8(text);
    if (mask & DEBUG_OUTPUT_DEBUGGEE) {
        std::lock_guard<std::mutex> g(state_mu_);
        debuggee_.add(s);
        return;
    }
    if (capturing_) {
        cap_.add(s);
        if (mask & (DEBUG_OUTPUT_ERROR | DEBUG_OUTPUT_WARNING)) cap_err_.add(s);
        return;
    }
    std::lock_guard<std::mutex> g(state_mu_);
    async_.add(s);
}

void Host::on_event(const std::string& type, json data) {
    std::lock_guard<std::mutex> g(state_mu_);
    if (type == "exit_process" && data.contains("exit_code")) exit_code_ = data["exit_code"].get<ULONG>();
    EventRec e;
    e.seq = ++ev_seq_;
    e.time = now_ms();
    e.type = type;
    e.data = std::move(data);
    events_.push_back(std::move(e));
    while (events_.size() > kMaxEvents) events_.pop_front();
}

void Host::on_breakpoint_hit(ULONG id) { bp_hits_[id]++; }

// ---------------------------------------------------------------------------
// State helpers (engine thread)

bool Host::has_target() {
    if (starting_) return true;
    ULONG st = 0;
    if (FAILED(control_->GetExecutionStatus(&st))) return false;
    return (st & DEBUG_STATUS_MASK) != DEBUG_STATUS_NO_DEBUGGEE;
}

bool Host::is_running() {
    if (starting_) return true;
    ULONG st = 0;
    if (FAILED(control_->GetExecutionStatus(&st))) return false;
    st &= DEBUG_STATUS_MASK;
    return st != DEBUG_STATUS_BREAK && st != DEBUG_STATUS_NO_DEBUGGEE && st != DEBUG_STATUS_NO_CHANGE;
}

void Host::refresh_state() {
    int s;
    if (starting_) s = TS_STARTING;
    else if (is_running()) s = TS_RUNNING;
    else if (has_target()) s = TS_BREAK;
    else if (target_exited_) s = TS_EXITED;
    else s = TS_NO_TARGET;
    tstate_ = s;
}

void Host::begin_resume(const std::string& kind) {
    resume_kind_ = kind;
    std::lock_guard<std::mutex> g(state_mu_);
    resume_seq_ = ev_seq_;
    running_since_ = now_ms();
}

uint64_t Host::current_ip() {
    ULONG64 ip = 0;
    if (FAILED(regs_->GetInstructionOffset(&ip))) return 0;
    return ip;
}

std::string Host::name_at(uint64_t addr, uint64_t* disp_out, ULONG inline_ctx) {
    wchar_t name[1024];
    ULONG64 disp = 0;
    HRESULT hr = inline_ctx
                     ? symbols_->GetNameByInlineContextWide(addr, inline_ctx, name, ARRAYSIZE(name), nullptr, &disp)
                     : symbols_->GetNameByOffsetWide(addr, name, ARRAYSIZE(name), nullptr, &disp);
    if (FAILED(hr)) return {};
    if (disp_out) *disp_out = disp;
    return to_utf8(name);
}

json Host::location_at(uint64_t ip, ULONG inline_ctx, bool adjust_for_return) {
    json loc = {{"ip", hex(ip)}};
    uint64_t disp = 0;
    std::string fn = name_at(ip, &disp, inline_ctx);
    if (!fn.empty()) {
        loc["symbol"] = disp ? fn + "+" + hex(disp) : fn;
        loc["function"] = fn;
    }
    wchar_t file[MAX_PATH * 2];
    ULONG line = 0;
    ULONG64 ldisp = 0;
    uint64_t q = adjust_for_return && ip ? ip - 1 : ip;
    HRESULT hr = inline_ctx ? symbols_->GetLineByInlineContextWide(q, inline_ctx, &line, file, ARRAYSIZE(file),
                                                                     nullptr, &ldisp)
                            : symbols_->GetLineByOffsetWide(q, &line, file, ARRAYSIZE(file), nullptr, &ldisp);
    if (SUCCEEDED(hr) && line != 0xF00F00) {  // 0xF00F00 = MSVC "hidden" line (compiler-generated code)
        loc["file"] = to_utf8(file);
        loc["line"] = line;
    }
    return loc;
}

json Host::current_location() {
    ULONG64 ip = 0;
    if (FAILED(regs_->GetInstructionOffset(&ip))) return nullptr;
    return location_at(ip);
}

json Host::target_info() {
    json t = json::object();
    ULONG pid = 0;
    if (SUCCEEDED(sys_->GetCurrentProcessSystemId(&pid))) {
        t["pid"] = pid;
        target_pid_ = pid;
    }
    wchar_t exe[MAX_PATH * 2];
    if (SUCCEEDED(sys_->GetCurrentProcessExecutableNameWide(exe, ARRAYSIZE(exe), nullptr))) t["executable"] = to_utf8(exe);
    t["mode"] = launched_ ? "launched" : noninvasive_ ? "attached_noninvasive" : attached_ ? "attached" : "unknown";
    if (pid) {
        std::string arch = process_arch(pid);
        if (!arch.empty()) {
            t["arch"] = arch;
            std::string mine = to_utf8(DBGHOST_ARCH);
            if (arch == "x86" && mine != "x86")
                t["note"] = "32-bit process debugged by the " + mine +
                            " host: stacks may show the WOW64 layer; run exec('.effmach x86') or use the x86 "
                            "dbghost.exe for clean 32-bit stacks";
        }
    }
    std::lock_guard<std::mutex> g(state_mu_);
    target_cache_ = t;
    return t;
}

json Host::event_summary_locked(uint64_t since) {
    std::map<std::string, int> counts;
    json notable = json::array();
    json modules = json::array();
    int module_total = 0;
    for (auto& e : events_) {
        if (e.seq <= since) continue;
        counts[e.type]++;
        if (e.type == "load_module") {
            if (++module_total <= 40) modules.push_back(e.data.value("module", std::string()));
        } else if (e.type == "create_thread" || e.type == "exit_thread" || e.type == "unload_module") {
            // counted only
        } else {
            json n = e.data;
            n["type"] = e.type;
            n["seq"] = e.seq;
            notable.push_back(n);
            if (notable.size() > 20) notable.erase(notable.begin());
        }
    }
    if (counts.empty()) return nullptr;
    json s = {{"counts", counts}};
    if (!notable.empty()) s["notable"] = notable;
    if (!modules.empty()) {
        s["loaded_modules"] = modules;
        if (module_total > 40) s["loaded_modules_omitted"] = module_total - 40;
    }
    return s;
}

json Host::stop_reason(json& stop) {
    last_stop_second_chance_ = false;
    ULONG type = 0, pid = 0, tid = 0, used = 0, dused = 0;
    union {
        DEBUG_LAST_EVENT_INFO_EXCEPTION ex;
        DEBUG_LAST_EVENT_INFO_BREAKPOINT bp;
        DEBUG_LAST_EVENT_INFO_EXIT_PROCESS ep;
        DEBUG_LAST_EVENT_INFO_LOAD_MODULE lm;
        BYTE raw[512];
    } extra = {};
    wchar_t desc[1024] = {};
    HRESULT h = control_->GetLastEventInformationWide(&type, &pid, &tid, &extra, sizeof extra, &used, desc,
                                                      ARRAYSIZE(desc), &dused);
    if (FAILED(h)) type = 0;
    uint64_t ip = current_ip();

    const char* want = nullptr;
    switch (type) {
        case DEBUG_EVENT_BREAKPOINT: want = "breakpoint"; break;
        case DEBUG_EVENT_EXCEPTION: want = "exception"; break;
        case DEBUG_EVENT_EXIT_PROCESS: want = "exit_process"; break;
        case DEBUG_EVENT_CREATE_PROCESS: want = "create_process"; break;
        case DEBUG_EVENT_LOAD_MODULE: want = "load_module"; break;
        case DEBUG_EVENT_UNLOAD_MODULE: want = "unload_module"; break;
        case DEBUG_EVENT_CREATE_THREAD: want = "create_thread"; break;
        case DEBUG_EVENT_EXIT_THREAD: want = "exit_thread"; break;
        case DEBUG_EVENT_SYSTEM_ERROR: want = "system_error"; break;
    }
    // Snapshot the newest matching event recorded since we resumed.
    std::optional<EventRec> latest;
    if (want) {
        std::lock_guard<std::mutex> g(state_mu_);
        for (auto it = events_.rbegin(); it != events_.rend() && it->seq > resume_seq_; ++it) {
            if (it->type == want) {
                latest = *it;
                break;
            }
        }
    }
    // The engine's "last event" is sticky: after a step it still names the previous event.
    // Treat it as the stop cause only if it happened since we resumed and it is where we are.
    bool fresh = false;
    stop_event_seq_ = 0;
    if (latest) {
        if (type == DEBUG_EVENT_EXCEPTION)
            fresh = extra.ex.ExceptionRecord.ExceptionAddress == ip;
        else if (type == DEBUG_EVENT_BREAKPOINT)
            // A data breakpoint traps after the accessing instruction, away from its own address.
            fresh = latest->data.value("data", false) || latest->data.value("address", std::string()) == hex(ip);
        else
            fresh = true;
    }

    std::string reason;
    std::string hint;
    if (fresh) {
        stop_event_seq_ = latest->seq;
        stop["description"] = trim(to_utf8(desc));
        switch (type) {
            case DEBUG_EVENT_EXCEPTION: {
                const auto& rec = extra.ex.ExceptionRecord;
                json ex = exception_json(rec, extra.ex.FirstChance != 0);
                if (rec.ExceptionCode == 0x80000003 || rec.ExceptionCode == 0x4000001F) {
                    if (initial_pending_ && launched_) {
                        reason = "initial_breakpoint";
                        hint = "Stopped at the loader breakpoint, before the program's own code runs. Set "
                               "breakpoints with bp_set, then go().";
                    } else if (initial_pending_) {
                        reason = "attach_breakpoint";
                        hint = "Attached. The current thread is the debugger's break-in thread; use threads() "
                               "and stack(thread=N) to look at the program's threads, go() to resume.";
                    } else if (interrupt_requested_) {
                        reason = "interrupt";
                        hint = "Interrupted. The current thread is the debugger's break-in thread; use threads() "
                               "and stack(thread=N) to see what the program was doing.";
                    } else {
                        reason = "breakpoint_instruction";
                        stop["exception"] = ex;
                        hint = "Hit a hard-coded breakpoint (int 3 / __debugbreak) in the program.";
                    }
                } else {
                    reason = "exception";
                    stop["exception"] = ex;
                    last_stop_second_chance_ = !extra.ex.FirstChance;
                    hint = extra.ex.FirstChance
                               ? "First-chance exception: the program has not handled it yet. go() passes it to "
                                 "the program's handlers; go(handled=true) swallows it and re-runs the instruction."
                               : "Second-chance (unhandled) exception. Inspect now with stack(), locals(), "
                                 "exec('!analyze -v'). go() lets the process die (gn); go(handled=true) re-runs "
                                 "the faulting instruction.";
                }
                break;
            }
            case DEBUG_EVENT_BREAKPOINT: {
                reason = "breakpoint";
                ULONG id = extra.bp.Id;
                if (!bp_meta_.count(id) && resume_kind_ == "step") {
                    // The engine's own temporary breakpoint (gu sets one at the return address).
                    reason = "step_complete";
                    break;
                }
                stop["breakpoint_id"] = id;
                auto m = bp_meta_.find(id);
                if (m != bp_meta_.end()) {
                    stop["breakpoint_location"] = m->second.location;
                    if (!m->second.condition.empty()) stop["breakpoint_condition"] = m->second.condition;
                }
                stop["breakpoint_hits"] = bp_hits_[id];
                break;
            }
            case DEBUG_EVENT_EXIT_PROCESS:
                reason = "exit_process";
                stop["exit_code"] = extra.ep.ExitCode;
                stop["description"] = "Process exiting with code " + std::to_string(extra.ep.ExitCode) + " (" +
                                      hex(extra.ep.ExitCode) + ")";
                hint = "The process is exiting (final breakpoint). go() lets it finish, after which the "
                       "session has no target.";
                break;
            case DEBUG_EVENT_CREATE_PROCESS: reason = "create_process"; break;
            case DEBUG_EVENT_LOAD_MODULE:
                reason = "load_module";
                stop["module_base"] = hex(extra.lm.Base);
                if (latest->data.contains("module")) stop["module"] = latest->data["module"];
                if (latest->data.contains("image")) stop["image"] = latest->data["image"];
                hint = "Stopped as the module loaded (break_on_load): its code is mapped but its DllMain has "
                       "not run yet. Breakpoints on its functions can be set now (exported names always bind; "
                       "if a symbol does not resolve yet, bp_set says so).";
                break;
            default: reason = want ? want : "event"; break;
        }
    } else if (initial_pending_ && noninvasive_) {
        reason = "attached_noninvasive";
        hint = "Noninvasive attach: threads are suspended and memory/stacks can be read, but there is no "
               "go/step/breakpoints. End with detach.";
    } else if (resume_kind_ == "step") {
        reason = "step_complete";
    } else if (resume_kind_ == "run_to") {
        reason = "run_to_complete";
    } else if (interrupt_requested_) {
        reason = "interrupt";
    } else {
        reason = "unknown";
        if (desc[0]) stop["last_event"] = trim(to_utf8(desc));
    }
    stop["reason"] = reason;
    return hint.empty() ? json() : json(hint);
}

json Host::build_stop_report() {
    json r = {{"state", "break"}};
    json stop = json::object();
    json hint = stop_reason(stop);
    r["stop"] = stop;
    std::string reason = stop.value("reason", std::string());
    json tinfo = target_info();  // refreshes the cache used while running
    if (initial_pending_ || reason == "exit_process") r["target"] = tinfo;
    ULONG eng = 0, sys = 0;
    if (SUCCEEDED(sys_->GetCurrentThreadId(&eng)) && SUCCEEDED(sys_->GetCurrentThreadSystemId(&sys)))
        r["thread"] = {{"id", eng}, {"tid", sys}};
    r["location"] = current_location();
    if (hint.is_null() && (reason == "breakpoint" || reason == "run_to_complete")) {
        std::string sym = r["location"].value("symbol", std::string());
        if (!sym.empty() && sym.find('+') == std::string::npos) {
            ULONG mach = 0;
            control_->GetEffectiveProcessorType(&mach);
            std::string args = mach == IMAGE_FILE_MACHINE_I386
                                   ? "arguments are on the stack above the return address at [esp]"
                               : mach == IMAGE_FILE_MACHINE_ARM64
                                   ? "arguments are still in registers x0-x7"
                                   : "arguments are still in registers rcx, rdx, r8, r9";
            hint = "Stopped on the first instruction of the function, before its prolog: " + args +
                   ", and locals() shows uninitialized values. step() once to reach the first source line.";
        }
    }
    {
        std::lock_guard<std::mutex> g(state_mu_);
        // Skip the summary when the only new event is the one that caused this stop.
        bool only_cause =
            ev_seq_ == ev_reported_ + 1 && !events_.empty() && events_.back().seq == stop_event_seq_;
        json ev = only_cause ? json() : event_summary_locked(ev_reported_);
        ev_reported_ = ev_seq_;
        if (!ev.is_null()) r["events"] = ev;
        std::string out = strip_noise(async_.take());
        if (!out.empty()) r["output"] = out;
        std::string dbo = debuggee_.take();
        if (!dbo.empty()) r["debuggee_output"] = dbo;
    }
    if (!hint.is_null()) r["hint"] = hint;
    return r;
}

uint64_t Host::eval_u64(const json& v, const char* what) {
    if (v.is_number_unsigned()) return v.get<uint64_t>();
    if (v.is_number_integer()) return (uint64_t)v.get<int64_t>();
    if (!v.is_string() || v.get<std::string>().empty())
        throw_rpc("bad_params", std::string(what) + " must be an expression string or a number");
    std::string s = v.get<std::string>();
    DEBUG_VALUE dv = {};
    ULONG rem = 0;
    HRESULT hr = control_->EvaluateWide(to_wide(s).c_str(), DEBUG_VALUE_INT64, &dv, &rem);
    if (FAILED(hr))
        throw_rpc("bad_expression", std::string("could not evaluate ") + what + " '" + s +
                                        "' (MASM syntax: numbers are hex by default, 0n for decimal; "
                                        "symbols as module!name)",
                  hr);
    return dv.I64;
}

ULONG Host::resolve_thread(const json& p, bool* specified) {
    *specified = false;
    if (p.contains("thread") && !p["thread"].is_null()) {
        *specified = true;
        return p["thread"].get<ULONG>();
    }
    if (p.contains("tid") && !p["tid"].is_null()) {
        ULONG id = 0;
        HRESULT hr = sys_->GetThreadIdBySystemId(p["tid"].get<ULONG>(), &id);
        if (FAILED(hr)) throw_rpc("not_found", "no thread with system id " + std::to_string(p["tid"].get<ULONG>()), hr);
        *specified = true;
        return id;
    }
    ULONG cur = 0;
    sys_->GetCurrentThreadId(&cur);
    return cur;
}

static void need_stopped_target(Host*, bool has_target) {
    if (!has_target) throw_rpc("no_target", "no target; launch or attach first");
}

// ---------------------------------------------------------------------------
// Engine loop

void Host::engine_loop() {
    while (!quit_) {
        while (auto r = pop_request()) {
            dispatch(*r);
            if (trace_enabled()) {
                ULONG st = 0;
                control_->GetExecutionStatus(&st);
                log_line("after %s: status %lu state=%s", r->method.c_str(), st, tstate_name(tstate_.load()));
            }
            if (quit_) return;
        }
        refresh_state();
        if (!ts_running(tstate_.load())) {
            std::unique_lock<std::mutex> lk(q_mu_);
            q_cv_.wait_for(lk, std::chrono::milliseconds(250), [this] { return !queue_.empty() || quit_.load(); });
            continue;
        }

        HRESULT hr = control_->WaitForEvent(0, INFINITE);
        ULONG st = 0;
        control_->GetExecutionStatus(&st);
        st &= DEBUG_STATUS_MASK;
        if (trace_enabled()) log_line("WaitForEvent -> %s, status %lu", hr_text(hr).c_str(), st);
        if (hr == S_OK) {
            resume_failures_ = 0;
            starting_ = false;
            on_stopped();
        } else if (st == DEBUG_STATUS_NO_DEBUGGEE || hr == E_UNEXPECTED) {
            resume_failures_ = 0;
            on_target_gone(hr);
        } else if (st == DEBUG_STATUS_BREAK && ++resume_failures_ >= 3) {
            // The engine refuses to run (for example a breakpoint expression that no longer
            // evaluates). Retrying forever would leave the target frozen while reporting
            // "running"; report it as a stop instead.
            log_line("WaitForEvent returned %s with status %lu %d times; reporting resume_failed",
                     hr_text(hr).c_str(), st, resume_failures_);
            resume_failures_ = 0;
            on_resume_failed(hr);
        } else {
            // Not expected with an infinite wait. Retry a few times before giving up.
            log_line("WaitForEvent returned %s with status %lu; resuming", hr_text(hr).c_str(), st);
            if (st == DEBUG_STATUS_BREAK) control_->SetExecutionStatus(DEBUG_STATUS_GO);
            Sleep(20);
        }
    }
}

void Host::dispatch(Request& r) {
    const std::string& m = r.method;
    if (m == "break" || m == "wait") {
        handle_wait_request(r, m == "break");
        return;
    }
    auto it = handlers_.find(m);
    if (it == handlers_.end()) {
        respond_error(r.id, "unknown_method", "unknown method '" + m + "'");
        return;
    }
    if (is_running() && m != "hello" && m != "status" && m != "events" && m != "list_processes" &&
        m != "detach" && m != "terminate" && m != "shutdown") {
        refresh_state();
        respond_error(r.id, "target_running",
                      "the target is running; call wait (block until it stops) or break (interrupt it) first");
        return;
    }
    control_->GetInterrupt();  // clear a stale interrupt so it cannot abort this request
    if (m == "go" || m == "step" || m == "run_to" || m == "exec" || m == "launch" || m == "attach") {
        std::lock_guard<std::mutex> g(state_mu_);
        unreported_stop_ = nullptr;
    }

    static const std::set<std::string> wait_style = {"launch", "attach", "go", "step", "run_to"};
    int64_t tmo = r.params.value("timeout_ms", (int64_t)0);
    cap_.clear();
    cap_err_.clear();
    capturing_ = true;
    exec_timed_out_ = false;
    if (!wait_style.count(m)) exec_deadline_ = now_ms() + (tmo > 0 ? tmo : kDefaultExecTimeoutMs);

    HandlerResult res;
    bool ok = true;
    RpcError err;
    try {
        res = it->second(r.params);
    } catch (const RpcError& e) {
        ok = false;
        err = e;
    } catch (const std::exception& e) {
        ok = false;
        err = {"internal_error", e.what(), S_OK};
    }
    exec_deadline_ = 0;
    capturing_ = false;
    std::string output = strip_noise(cap_.take());
    std::string errors = trim(strip_noise(cap_err_.take()));
    bool timed_out = exec_timed_out_.exchange(false);
    refresh_state();

    if (!ok) {
        respond_error(r.id, err.code, err.message, err.hr, errors, err.data);
        return;
    }
    if (timed_out) {
        res.result["timed_out"] = true;
        res.result["hint"] = "the command ran past timeout_ms and was interrupted; output may be partial";
    }
    if (res.quiet) output.clear();
    if (res.wait_ms > 0 && ts_running(tstate_.load())) {
        PendingWait w;
        w.id = r.id;
        w.method = m;
        w.started = now_ms();
        w.deadline = w.started + res.wait_ms;
        w.base = res.result;
        w.output = res.include_output ? output : std::string();
        w.on_stop = res.on_stop;
        w.quiet = res.quiet;
        std::lock_guard<std::mutex> g(state_mu_);
        waits_.push_back(std::move(w));
        return;
    }
    if (res.include_output) {
        res.result["output"] = output;
        if (!errors.empty()) res.result["errors"] = errors;
    } else if (!errors.empty()) {
        res.result["engine_messages"] = errors;
    }
    if (ts_running(tstate_.load()) && !res.result.contains("state")) res.result["state"] = "running";
    respond(r.id, res.result);
}

void Host::handle_wait_request(Request& r, bool is_break) {
    refresh_state();
    if (add_wait_if_running(r, is_break ? 5000 : kDefaultRunWaitMs)) return;
    if (is_break) {
        control_->GetInterrupt();
        interrupt_requested_ = false;
    }
    std::lock_guard<std::mutex> g(state_mu_);
    if (!unreported_stop_.is_null()) {
        json res = unreported_stop_;
        unreported_stop_ = nullptr;
        res["waited_ms"] = 0;
        respond(r.id, res);
        return;
    }
    json res = {{"state", tstate_name(tstate_.load())}, {"note", "the target is not running"}};
    if (!last_stop_.is_null()) res["last_stop"] = last_stop_;
    respond(r.id, res);
}

void Host::on_resume_failed(HRESULT hr) {
    std::string text;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        text = async_.s;
    }
    json forced = {{"stop", {{"reason", "resume_failed"},
                             {"description", "The debugger engine refused to resume the target (" + hr_text(hr) +
                                                 "). The target has not moved since the last stop."}}}};
    static const std::regex bp_re(R"(Breakpoint (\d+)'s offset expression evaluation failed)");
    std::smatch m;
    if (std::regex_search(text, m, bp_re)) {
        ULONG id = std::stoul(m[1].str());
        forced["stop"]["breakpoint"] = id;
        std::string loc = bp_meta_.count(id) ? bp_meta_[id].location : std::string();
        forced["hint"] = "Breakpoint " + std::to_string(id) + (loc.empty() ? "" : " ('" + loc + "')") +
                         " no longer evaluates, and the engine will not run while it fails. Remove it "
                         "(bp_remove) or disable it (bp_enable enabled=false), then go again.";
    } else {
        forced["hint"] = "Check output for the engine's reason. Breakpoints that no longer resolve are the usual "
                         "cause: try bp_list and remove suspicious ones, then go again.";
    }
    on_stopped(&forced);
}

void Host::on_stopped(const json* forced) {
    bool first_attach_stop = initial_pending_ && attached_ && !noninvasive_;
    json stop = build_stop_report();
    if (forced) {
        stop["stop"] = (*forced)["stop"];
        stop["hint"] = (*forced)["hint"];
        stop.erase("events");
        if (stop.contains("output")) {  // the same message repeats once per failed attempt
            std::string out = stop["output"].get<std::string>();
            if (out.size() > 2000) stop["output"] = out.substr(out.size() - 2000);
        }
        std::lock_guard<std::mutex> g(state_mu_);
        for (auto& w : waits_) w.on_stop = nullptr;  // launch continuations must not resume into the same failure
    }
    if (first_attach_stop) {
        // If dbghost dies, do not take the attached process down with it (unless asked to).
        int n = set_debug_objects_kill_on_close(kill_on_exit_);
        if (n <= 0) log_line("warning: could not change kill-on-exit for the attached process (%d)", n);
    }
    initial_pending_ = false;
    interrupt_requested_ = false;
    control_->GetInterrupt();  // a break request that raced with this event must not linger

    // Continuations (launch stop_at=...) run on this thread, outside the lock.
    std::vector<std::function<bool(json&)>> conts;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        for (auto& w : waits_)
            if (w.on_stop) {
                conts.push_back(std::move(w.on_stop));
                w.on_stop = nullptr;
            }
    }
    bool resumed = false;
    for (auto& f : conts)
        if (f(stop)) resumed = true;
    if (resumed && is_running()) {
        refresh_state();
        bool respond_running = stop.value("respond_running", false);
        int64_t wait_more = stop.value("wait_more_ms", (int64_t)-1);
        std::lock_guard<std::mutex> g(state_mu_);
        if (!waits_.empty()) waits_[0].output += stop.value("output", std::string());
        if (wait_more >= 0)
            for (auto& w : waits_) w.deadline = std::min<int64_t>(w.deadline, now_ms() + wait_more);
        if (respond_running) {
            for (auto& w : waits_) {
                json res = w.base;
                res["state"] = "running";
                if (!w.quiet && !w.output.empty()) res["output"] = w.output;
                respond(w.id, res);
            }
            waits_.clear();
        }
        return;
    }
    stop.erase("respond_running");
    std::string reason = stop["stop"].value("reason", std::string());
    last_stop_exit_ = reason == "exit_process";
    tstate_ = TS_BREAK;

    std::lock_guard<std::mutex> g(state_mu_);
    last_stop_ = stop;
    last_stop_.erase("output");
    last_stop_.erase("debuggee_output");
    last_stop_.erase("events");
    running_since_ = 0;
    if (waits_.empty()) unreported_stop_ = stop;  // handed to the next wait()
    bool first = true;
    for (auto& w : waits_) {
        json res = w.base;
        for (auto& [k, v] : stop.items()) {
            if (!first && (k == "output" || k == "debuggee_output" || k == "events")) continue;
            res[k] = v;
        }
        std::string out = w.output + (first ? stop.value("output", std::string()) : std::string());
        if (w.quiet) res.erase("output");
        else if (!out.empty()) res["output"] = out;
        res["waited_ms"] = now_ms() - w.started;
        respond(w.id, res);
        first = false;
    }
    waits_.clear();
}

void Host::on_target_gone(HRESULT hr) {
    starting_ = false;
    target_exited_ = true;
    last_stop_exit_ = false;
    launched_ = attached_ = noninvasive_ = false;
    target_pid_ = 0;
    tstate_ = TS_EXITED;
    std::lock_guard<std::mutex> g(state_mu_);
    json res = {{"state", "exited"}, {"stop", {{"reason", "target_exited"}}}};
    if (exit_code_) res["exit_code"] = *exit_code_;
    if (hr != E_UNEXPECTED && FAILED(hr)) res["hr"] = hr_text(hr);
    json ev = event_summary_locked(ev_reported_);
    ev_reported_ = ev_seq_;
    if (!ev.is_null()) res["events"] = ev;
    std::string out = strip_noise(async_.take());
    std::string dbo = debuggee_.take();
    if (!dbo.empty()) res["debuggee_output"] = dbo;
    res["hint"] = "The process has exited; this session has no target any more.";
    last_stop_ = res;
    running_since_ = 0;
    if (waits_.empty()) unreported_stop_ = res;
    bool first = true;
    for (auto& w : waits_) {
        json r = w.base;
        for (auto& [k, v] : res.items()) r[k] = v;
        std::string o = w.output + (first ? out : std::string());
        if (!o.empty() && !w.quiet) r["output"] = o;
        r["waited_ms"] = now_ms() - w.started;
        respond(w.id, r);
        first = false;
    }
    waits_.clear();
}

// End the debugging session and report three separate things: what was asked and done, what the
// engine said, and what the target process itself shows afterwards. If the engine refuses, the
// session is kept and the error thrown, unless this host is `closing` anyway.
json Host::end_session(const std::string& requested, bool closing) {
    json out = {{"requested_action", requested}};
    if (!has_target()) {
        out["effective_action"] = "none";
        out["debugger"] = {{"outcome", "no_target"}};
        out["target"] = {{"outcome", target_exited_ ? "exited" : "none"}};
        std::lock_guard<std::mutex> g(state_mu_);
        if (target_exited_ && exit_code_) out["target"]["exit_code"] = *exit_code_;
        return out;
    }
    std::string action = requested;
    if (action == "auto") action = (attached_ || noninvasive_) ? "detach" : "terminate";
    out["effective_action"] = action;

    ULONG pid = target_pid_.load();
    if (!pid) sys_->GetCurrentProcessSystemId(&pid);
    // Opened first: once the process is gone its pid could belong to another one.
    HANDLE process = pid ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
    DWORD open_error = process ? 0 : pid ? GetLastError() : ERROR_INVALID_PARAMETER;

    HRESULT hr = client_->EndSession(action == "detach" ? DEBUG_END_ACTIVE_DETACH : DEBUG_END_ACTIVE_TERMINATE);
    out["debugger"] = {{"outcome", SUCCEEDED(hr) ? "ended" : "failed"}};
    if (FAILED(hr)) {
        log_line("EndSession(%s) failed: %s", action.c_str(), hr_text(hr).c_str());
        out["debugger"]["hr"] = hr_text(hr);
    }
    out["target"] =
        observe_process(pid, process, open_error, SUCCEEDED(hr) && action == "terminate" ? kTargetExitWaitMs : 0);
    if (process) CloseHandle(process);
    if (FAILED(hr) && !closing) {
        refresh_state();
        throw RpcError{"engine_error", "could not " + action + " the target; the session is still open", hr, out};
    }
    starting_ = false;
    launched_ = attached_ = noninvasive_ = false;
    last_stop_exit_ = false;
    target_pid_ = 0;
    refresh_state();
    std::lock_guard<std::mutex> g(state_mu_);
    unreported_stop_ = nullptr;
    running_since_ = 0;
    for (auto& w : waits_) respond(w.id, {{"state", "no_target"}, {"stop", {{"reason", "session_ended"}}}});
    waits_.clear();
    last_stop_ = {{"state", "no_target"}, {"stop", {{"reason", "session_ended"}, {"action", action}}}};
    target_cache_ = nullptr;
    return out;
}

// ---------------------------------------------------------------------------
// Handlers: session

json Host::hello_info() {
    return {{"version", DBGHOST_VERSION},
            {"protocol", DBGHOST_PROTOCOL},
            {"arch", to_utf8(DBGHOST_ARCH)},
            {"dbgeng_dir", to_utf8(dbgeng_dir_)},
            {"dbgeng_version", dbgeng_version_},
            {"allow_shell", allow_shell_}};
}

HandlerResult Host::h_hello(const json&) {
    HandlerResult h;
    h.result = hello_info();
    return h;
}

HandlerResult Host::h_launch(const json& p) {
    if (has_target()) throw_rpc("already_has_target", "this session already has a target; end it first");
    std::string cmd = p.value("command_line", std::string());
    if (cmd.empty()) throw_rpc("bad_params", "command_line is required");
    apply_session_defaults(p);

    std::string console = p.value("console", std::string("new"));
    DEBUG_CREATE_PROCESS_OPTIONS o = {};
    o.CreateFlags = (p.value("child_processes", false) ? DEBUG_PROCESS : DEBUG_ONLY_THIS_PROCESS) |
                    CREATE_DEFAULT_ERROR_MODE | (console == "hidden" ? CREATE_NO_WINDOW : CREATE_NEW_CONSOLE);
    o.EngCreateFlags = DEBUG_ECREATE_PROCESS_DEFAULT;

    std::wstring wcmd = to_wide(cmd);
    std::vector<wchar_t> cmdbuf(wcmd.begin(), wcmd.end());
    cmdbuf.push_back(0);
    std::wstring cwd = to_wide(p.value("cwd", std::string()));
    std::vector<wchar_t> env;
    if (p.contains("env") && p["env"].is_object() && !p["env"].empty()) {
        // No CREATE_UNICODE_ENVIRONMENT here: with it the engine answers E_NOTIMPL. The wide call
        // takes a Unicode block without being told.
        env = build_environment(p["env"]);
    }
    HRESULT hr = client_->CreateProcess2Wide(0, cmdbuf.data(), &o, sizeof o, cwd.empty() ? nullptr : cwd.c_str(),
                                             env.empty() ? nullptr : env.data());
    if (FAILED(hr)) throw_rpc("launch_failed", "could not start '" + cmd + "'", hr);

    launched_ = true;
    attached_ = noninvasive_ = false;
    target_exited_ = false;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        exit_code_.reset();
        last_stop_ = nullptr;
        target_cache_ = {{"mode", "launched"}, {"command_line", cmd}};
    }
    starting_ = true;
    initial_pending_ = true;
    kill_on_exit_ = true;
    begin_resume("launch");

    HandlerResult h;
    h.result = {{"launched", cmd}};
    h.include_output = true;
    h.quiet = !p.value("verbose", false);
    h.wait_ms = p.value("timeout_ms", kDefaultStartWaitMs);
    std::string stop_at = p.value("stop_at", std::string("initial"));
    h.result["stop_at"] = stop_at;
    // With stop_at=none, wait this long for an early stop (crash at startup, quick exit) before
    // answering "running".
    int64_t run_wait = p.value("run_wait_ms", 3000);
    if (stop_at != "initial") {
        h.on_stop = [this, stop_at, run_wait](json& stop) -> bool {
            if (stop["stop"].value("reason", std::string()) != "initial_breakpoint") return false;
            if (stop_at == "none") {
                begin_resume("go");
                control_->SetExecutionStatus(DEBUG_STATUS_GO);
                stop["wait_more_ms"] = run_wait;
                return true;
            }
            std::string expr = stop_at == "entry" ? "$exentry" : stop_at;
            IDebugBreakpoint2* bp = nullptr;
            if (FAILED(control_->AddBreakpoint2(DEBUG_BREAKPOINT_CODE, DEBUG_ANY_ID, &bp))) return false;
            if (FAILED(bp->SetOffsetExpressionWide(to_wide(expr).c_str()))) {
                control_->RemoveBreakpoint2(bp);
                stop["hint"] = "could not set the stop_at breakpoint at '" + expr + "'; stopped at the loader breakpoint";
                return false;
            }
            bp->AddFlags(DEBUG_BREAKPOINT_ENABLED | DEBUG_BREAKPOINT_ONE_SHOT);
            ULONG id = 0;
            bp->GetId(&id);
            bp_meta_[id] = {expr, "", "(launch stop_at)"};
            bp_hits_[id] = 0;
            begin_resume("go");
            control_->SetExecutionStatus(DEBUG_STATUS_GO);
            return true;
        };
    }
    return h;
}

HandlerResult Host::h_attach(const json& p) {
    if (has_target()) throw_rpc("already_has_target", "this session already has a target; end it first");
    ULONG pid = p.value("pid", 0u);
    std::string name = p.value("name", std::string());
    if (!pid && name.empty()) throw_rpc("bad_params", "pid or name is required");
    if (!pid) {
        HRESULT hr = client_->GetRunningProcessSystemIdByExecutableNameWide(0, to_wide(name).c_str(),
                                                                            DEBUG_GET_PROC_ONLY_MATCH, &pid);
        if (hr == S_FALSE)
            throw_rpc("ambiguous", "more than one process is named '" + name + "'; pass pid (see list_processes)");
        if (FAILED(hr)) throw_rpc("not_found", "no running process named '" + name + "'", hr);
    }
    apply_session_defaults(p);
    bool nonin = p.value("noninvasive", false);
    ULONG flags = DEBUG_ATTACH_DEFAULT;
    if (nonin) {
        flags = DEBUG_ATTACH_NONINVASIVE;
        if (p.value("no_suspend", false)) flags |= DEBUG_ATTACH_NONINVASIVE_NO_SUSPEND;
    }
    HRESULT hr = client_->AttachProcess(0, pid, flags);
    if (FAILED(hr)) throw_rpc("attach_failed", "could not attach to pid " + std::to_string(pid), hr);

    attached_ = true;
    launched_ = false;
    noninvasive_ = nonin;
    target_exited_ = false;
    target_pid_ = pid;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        exit_code_.reset();
        last_stop_ = nullptr;
        target_cache_ = {{"mode", nonin ? "attached_noninvasive" : "attached"}, {"pid", pid}};
    }
    starting_ = true;
    initial_pending_ = true;
    kill_on_exit_ = p.value("kill_on_exit", false);
    begin_resume("attach");

    HandlerResult h;
    h.result = {{"attached", pid}, {"noninvasive", nonin}};
    h.include_output = true;
    h.quiet = !p.value("verbose", false);
    h.wait_ms = p.value("timeout_ms", kDefaultStartWaitMs);
    return h;
}

HandlerResult Host::h_list_processes(const json& p) {
    std::string filter = lower(p.value("filter", std::string()));
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) throw_rpc("engine_error", "cannot enumerate processes", HRESULT_FROM_WIN32(GetLastError()));
    json arr = json::array();
    PROCESSENTRY32W pe = {sizeof pe};
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (pe.th32ProcessID == 0) continue;
        std::string name = to_utf8(pe.szExeFile);
        if (!filter.empty() && lower(name).find(filter) == std::string::npos) continue;
        json e = {{"pid", pe.th32ProcessID}, {"name", name}, {"parent_pid", pe.th32ParentProcessID}};
        std::string arch = process_arch(pe.th32ProcessID);
        if (!arch.empty()) e["arch"] = arch;
        if (pe.th32ProcessID == GetCurrentProcessId()) e["note"] = "this debugger host";
        // Command lines are slow to fetch; only for a filtered list.
        if (!filter.empty()) {
            std::string cl = process_command_line(pe.th32ProcessID);
            if (!cl.empty()) e["command_line"] = cl;
        }
        arr.push_back(e);
        if (arr.size() >= 2000) break;
    }
    CloseHandle(snap);
    HandlerResult h;
    h.result = {{"processes", arr}, {"count", arr.size()}};
    return h;
}

HandlerResult Host::h_status(const json&) {
    HandlerResult h;
    if (is_running()) {
        h.result = running_status();
        return h;
    }
    h.result = {{"state", tstate_name(tstate_.load())}};
    if (has_target()) {
        h.result["target"] = target_info();
        ULONG eng = 0, sys = 0;
        if (SUCCEEDED(sys_->GetCurrentThreadId(&eng)) && SUCCEEDED(sys_->GetCurrentThreadSystemId(&sys)))
            h.result["thread"] = {{"id", eng}, {"tid", sys}};
        h.result["location"] = current_location();
        ULONG nbp = 0;
        if (SUCCEEDED(control_->GetNumberBreakpoints(&nbp))) h.result["breakpoints"] = nbp;
    }
    std::lock_guard<std::mutex> g(state_mu_);
    if (exit_code_) h.result["exit_code"] = *exit_code_;
    if (!last_stop_.is_null()) h.result["last_stop"] = last_stop_;
    h.result["pending_events"] = ev_seq_ - ev_drained_;
    return h;
}

// ---------------------------------------------------------------------------
// Handlers: execution control

bool Host::finish_if_exiting(HandlerResult& h) {
    if (!last_stop_exit_) return false;
    // At the final breakpoint the process is already gone; resuming just ends the session.
    client_->EndSession(DEBUG_END_ACTIVE_TERMINATE);
    launched_ = attached_ = noninvasive_ = false;
    last_stop_exit_ = false;
    target_exited_ = true;
    target_pid_ = 0;
    h.result = {{"state", "exited"}, {"stop", {{"reason", "target_exited"}}}};
    std::lock_guard<std::mutex> g(state_mu_);
    if (exit_code_) h.result["exit_code"] = *exit_code_;
    std::string dbo = debuggee_.take();
    if (!dbo.empty()) h.result["debuggee_output"] = dbo;
    h.result["hint"] = "The process has exited; this session has no target any more.";
    last_stop_ = h.result;
    return true;
}

HandlerResult Host::h_go(const json& p) {
    need_stopped_target(this, has_target());
    if (noninvasive_) throw_rpc("noninvasive", "this is a noninvasive attach: the process cannot be resumed, stepped or given breakpoints. Use detach, or attach again without noninvasive.");
    {
        HandlerResult done;
        if (finish_if_exiting(done)) return done;
    }
    ULONG st = DEBUG_STATUS_GO;
    if (p.contains("handled") && p["handled"].is_boolean())
        st = p["handled"].get<bool>() ? DEBUG_STATUS_GO_HANDLED : DEBUG_STATUS_GO_NOT_HANDLED;
    else if (last_stop_second_chance_)
        st = DEBUG_STATUS_GO_NOT_HANDLED;  // plain "g" would re-run the faulting instruction forever
    begin_resume("go");
    CHK(control_->SetExecutionStatus(st), "resume target");
    HandlerResult h;
    if (st == DEBUG_STATUS_GO_NOT_HANDLED && last_stop_second_chance_)
        h.result["note"] = "continued the second-chance exception as not handled (gn)";
    h.include_output = true;
    h.wait_ms = p.value("timeout_ms", kDefaultRunWaitMs);
    return h;
}

HandlerResult Host::h_step(const json& p) {
    need_stopped_target(this, has_target());
    if (noninvasive_) throw_rpc("noninvasive", "this is a noninvasive attach: the process cannot be resumed, stepped or given breakpoints. Use detach, or attach again without noninvasive.");
    {
        HandlerResult done;
        if (finish_if_exiting(done)) return done;
    }
    std::string kind = p.value("kind", std::string("over"));
    int count = p.value("count", 1);
    if (count < 1) count = 1;
    std::string level = p.value("level", std::string());
    if (level.empty()) {
        json loc = current_location();
        level = loc.is_object() && loc.contains("line") ? "source" : "instruction";
    }
    if (level != "source" && level != "instruction") throw_rpc("bad_params", "level must be source or instruction");
    control_->SetCodeLevel(level == "source" ? DEBUG_LEVEL_SOURCE : DEBUG_LEVEL_ASSEMBLY);
    std::string cmd;
    if (kind == "over") cmd = "p";
    else if (kind == "into") cmd = "t";
    else if (kind == "out") cmd = "gu";
    else throw_rpc("bad_params", "kind must be over, into or out");
    if (count > 1 && kind != "out") cmd += " 0n" + std::to_string(count);
    begin_resume("step");
    CHK(control_->ExecuteWide(DEBUG_OUTCTL_THIS_CLIENT, to_wide(cmd).c_str(),
                              DEBUG_EXECUTE_NOT_LOGGED | DEBUG_EXECUTE_NO_REPEAT),
        "step (" + cmd + ")");
    HandlerResult h;
    h.result = {{"step", kind}, {"level", level}};
    h.include_output = true;
    h.wait_ms = p.value("timeout_ms", kDefaultRunWaitMs);
    return h;
}

HandlerResult Host::h_run_to(const json& p) {
    need_stopped_target(this, has_target());
    if (noninvasive_) throw_rpc("noninvasive", "this is a noninvasive attach: the process cannot be resumed, stepped or given breakpoints. Use detach, or attach again without noninvasive.");
    {
        HandlerResult done;
        if (finish_if_exiting(done)) return done;
    }
    std::string loc = p.value("location", std::string());
    if (loc.empty()) throw_rpc("bad_params", "location is required (e.g. module!function or `file.cpp:42`)");
    begin_resume("run_to");
    CHK(control_->ExecuteWide(DEBUG_OUTCTL_THIS_CLIENT, to_wide("g " + loc).c_str(),
                              DEBUG_EXECUTE_NOT_LOGGED | DEBUG_EXECUTE_NO_REPEAT),
        "run to '" + loc + "'");
    HandlerResult h;
    h.result = {{"run_to", loc}};
    h.include_output = true;
    h.wait_ms = p.value("timeout_ms", kDefaultRunWaitMs);
    return h;
}

HandlerResult Host::h_exec(const json& p) {
    std::string cmd = p.value("command", std::string());
    if (trim(cmd).empty()) throw_rpc("bad_params", "command is required");
    // Classify resume commands so the next stop gets a sensible reason.
    std::string t = lower(trim(cmd));
    std::string first = t.substr(0, t.find_first_of(" \t;"));
    static const std::set<std::string> steps = {"p", "t", "pa", "ta", "pc", "tc", "pt", "tt", "ph", "th", "gu", "wt"};
    static const std::set<std::string> gos = {"g", "gh", "gn", "gc"};
    if ((steps.count(first) || gos.count(first)) && last_stop_exit_) {
        HandlerResult done;
        finish_if_exiting(done);
        done.result["command"] = cmd;
        return done;
    }
    if (steps.count(first)) begin_resume("step");
    else if (gos.count(first)) begin_resume(first == "g" && t.size() > 1 ? "run_to" : "go");

    HRESULT hr = control_->ExecuteWide(DEBUG_OUTCTL_THIS_CLIENT, to_wide(cmd).c_str(),
                                       DEBUG_EXECUTE_NOT_LOGGED | DEBUG_EXECUTE_NO_REPEAT);
    HandlerResult h;
    h.result = {{"command", cmd}, {"ok", SUCCEEDED(hr)}};
    if (FAILED(hr)) h.result["hr"] = hr_text(hr);
    h.include_output = true;
    h.wait_ms = p.value("wait_ms", kDefaultRunWaitMs);
    return h;
}

HandlerResult Host::h_detach(const json&) {
    HandlerResult h;
    h.result = end_session("detach", false);
    h.result["state"] = "no_target";
    h.result["action"] = "detach";
    return h;
}

HandlerResult Host::h_terminate(const json&) {
    HandlerResult h;
    h.result = end_session("terminate", false);
    h.result["state"] = "no_target";
    h.result["action"] = "terminate";
    return h;
}

HandlerResult Host::h_shutdown(const json& p) {
    uia_->stop();  // answers UI calls that are still outstanding; nothing may follow this reply
    HandlerResult h;
    h.result = end_session(p.value("action", std::string("auto")), true);
    h.result["shutdown"] = true;
    quit_ = true;
    return h;
}

// ---------------------------------------------------------------------------
// Handlers: inspection

HandlerResult Host::h_stack(const json& p) {
    need_stopped_target(this, has_target());
    bool spec = false;
    ULONG tid = resolve_thread(p, &spec);
    ThreadScope ts(sys_, tid, spec);
    int max = p.value("max_frames", 50);
    if (max < 1) max = 1;
    if (max > 2048) max = 2048;
    std::vector<DEBUG_STACK_FRAME_EX> frames((size_t)max);
    ULONG filled = 0;
    CHK(control_->GetStackTraceEx(0, 0, 0, frames.data(), (ULONG)max, &filled), "get stack trace");
    json arr = json::array();
    for (ULONG i = 0; i < filled; i++) {
        auto& f = frames[i];
        ULONG ictx = f.InlineFrameContext;
        bool is_inline = ((ictx >> 8) & 0xFF) == STACK_FRAME_TYPE_INLINE;
        json fr = {{"n", i}};
        json loc = location_at(f.InstructionOffset, is_inline ? ictx : 0, i > 0);
        for (auto& [k, v] : loc.items()) fr[k] = v;
        fr["ret"] = hex(f.ReturnOffset);
        fr["sp"] = hex(f.StackOffset);
        if (is_inline) fr["inline"] = true;
        arr.push_back(fr);
    }
    ULONG eng = 0, sys = 0;
    sys_->GetCurrentThreadId(&eng);
    sys_->GetCurrentThreadSystemId(&sys);
    HandlerResult h;
    h.result = {{"thread", {{"id", eng}, {"tid", sys}}}, {"frames", arr}};
    if (filled == (ULONG)max) h.result["truncated"] = true;
    return h;
}

HandlerResult Host::h_threads(const json&) {
    need_stopped_target(this, has_target());
    ULONG n = 0;
    CHK(sys_->GetNumberThreads(&n), "count threads");
    std::vector<ULONG> ids(n), sysids(n);
    if (n) CHK(sys_->GetThreadIdsByIndex(0, n, ids.data(), sysids.data()), "list threads");
    ULONG cur = 0, evt = DEBUG_ANY_ID;
    sys_->GetCurrentThreadId(&cur);
    sys_->GetEventThread(&evt);
    json arr = json::array();
    for (ULONG i = 0; i < n; i++) {
        char tidhex[16];
        snprintf(tidhex, sizeof tidhex, "%lx", (unsigned long)sysids[i]);
        json t = {{"id", ids[i]}, {"tid", sysids[i]}, {"tid_hex", tidhex}};
        if (ids[i] == cur) t["current"] = true;
        if (ids[i] == evt) t["event"] = true;
        if (SUCCEEDED(sys_->SetCurrentThreadId(ids[i]))) {
            json loc = current_location();
            if (loc.is_object())
                for (auto& [k, v] : loc.items()) t[k] = v;
        }
        std::string nm = thread_description(sysids[i]);
        if (!nm.empty()) t["name"] = nm;
        arr.push_back(t);
    }
    sys_->SetCurrentThreadId(cur);
    HandlerResult h;
    h.result = {{"threads", arr}, {"count", n}};
    return h;
}

HandlerResult Host::h_modules(const json& p) {
    need_stopped_target(this, has_target());
    std::string filter = lower(p.value("filter", std::string()));
    ULONG loaded = 0, unloaded = 0;
    CHK(symbols_->GetNumberModules(&loaded, &unloaded), "count modules");
    json arr = json::array();
    for (ULONG i = 0; i < loaded; i++) {
        ULONG64 base = 0;
        if (FAILED(symbols_->GetModuleByIndex(i, &base))) continue;
        auto name = [&](ULONG which) {
            wchar_t b[MAX_PATH * 2] = {};
            if (FAILED(symbols_->GetModuleNameStringWide(which, i, 0, b, ARRAYSIZE(b), nullptr))) return std::string();
            return to_utf8(b);
        };
        std::string mod = name(DEBUG_MODNAME_MODULE);
        std::string img = name(DEBUG_MODNAME_IMAGE);
        if (!filter.empty() && lower(mod).find(filter) == std::string::npos &&
            lower(img).find(filter) == std::string::npos)
            continue;
        DEBUG_MODULE_PARAMETERS mp = {};
        json m = {{"name", mod}, {"image", img}, {"base", hex(base)}};
        if (SUCCEEDED(symbols_->GetModuleParameters(1, nullptr, i, &mp))) {
            m["size"] = hex(mp.Size);
            m["end"] = hex(base + mp.Size);
            m["timestamp"] = hex(mp.TimeDateStamp);
            m["symbols"] = symtype_name(mp.SymbolType);
        }
        std::string symfile = name(DEBUG_MODNAME_SYMBOL_FILE);
        if (!symfile.empty() && symfile != img) m["symbol_file"] = symfile;
        arr.push_back(m);
    }
    HandlerResult h;
    h.result = {{"modules", arr}, {"count", arr.size()}, {"total_loaded", loaded}};
    if (unloaded) h.result["unloaded"] = unloaded;
    return h;
}

HandlerResult Host::h_registers(const json& p) {
    need_stopped_target(this, has_target());
    bool spec = false;
    ULONG tid = resolve_thread(p, &spec);
    ThreadScope ts(sys_, tid, spec);
    std::vector<std::string> names;
    if (p.contains("names") && p["names"].is_array()) {
        for (auto& n : p["names"]) names.push_back(n.get<std::string>());
    } else if (p.value("all", false)) {
        ULONG n = 0;
        regs_->GetNumberRegisters(&n);
        for (ULONG i = 0; i < n; i++) {
            wchar_t nm[64];
            DEBUG_REGISTER_DESCRIPTION d = {};
            if (SUCCEEDED(regs_->GetDescriptionWide(i, nm, ARRAYSIZE(nm), nullptr, &d)) &&
                !(d.Flags & DEBUG_REGISTER_SUB_REGISTER))
                names.push_back(to_utf8(nm));
        }
    } else {
        ULONG mach = 0;
        control_->GetEffectiveProcessorType(&mach);
        if (mach == IMAGE_FILE_MACHINE_AMD64)
            names = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
                     "r12", "r13", "r14", "r15", "rip", "efl", "cs", "ss", "ds", "es", "fs", "gs"};
        else if (mach == IMAGE_FILE_MACHINE_I386)
            names = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "efl", "cs", "ss", "ds", "es", "fs", "gs"};
        else if (mach == IMAGE_FILE_MACHINE_ARM64) {
            for (int i = 0; i <= 28; i++) names.push_back("x" + std::to_string(i));
            names.insert(names.end(), {"fp", "lr", "sp", "pc", "cpsr"});
        }
    }
    json regs = json::object();
    json missing = json::array();
    for (auto& n : names) {
        ULONG idx = 0;
        DEBUG_VALUE v = {};
        if (FAILED(regs_->GetIndexByNameWide(to_wide(n).c_str(), &idx)) || FAILED(regs_->GetValue(idx, &v))) {
            missing.push_back(n);
            continue;
        }
        regs[n] = fmt_value(v);
    }
    ULONG eng = 0, sys = 0;
    sys_->GetCurrentThreadId(&eng);
    sys_->GetCurrentThreadSystemId(&sys);
    HandlerResult h;
    h.result = {{"thread", {{"id", eng}, {"tid", sys}}}, {"registers", regs}};
    if (!missing.empty()) h.result["unknown"] = missing;
    return h;
}

HandlerResult Host::h_locals(const json& p) {
    need_stopped_target(this, has_target());
    bool spec = false;
    ULONG tid = resolve_thread(p, &spec);
    ThreadScope ts(sys_, tid, spec);
    ULONG frame = p.value("frame", 0u);
    int depth = p.value("depth", 0);
    if (depth < 0) depth = 0;
    if (depth > 3) depth = 3;
    ULONG max = p.value("max", 300u);

    CHK(symbols_->SetScopeFrameByIndex(frame), "select frame " + std::to_string(frame));
    IDebugSymbolGroup2* g = nullptr;
    HRESULT hr = symbols_->GetScopeSymbolGroup2(DEBUG_SCOPE_GROUP_ALL, nullptr, &g);
    if (FAILED(hr) || !g) {
        symbols_->ResetScope();
        throw_rpc("no_symbols", "no locals for this frame (is there a private PDB for this module?)", hr);
    }
    ULONG count = 0;
    g->GetNumberSymbols(&count);
    if (depth > 0) {
        for (ULONG i = 0; i < count && i < max; i++) {
            DEBUG_SYMBOL_PARAMETERS sp = {};
            if (FAILED(g->GetSymbolParameters(i, 1, &sp))) continue;
            ULONG level = sp.Flags & DEBUG_SYMBOL_EXPANSION_LEVEL_MASK;
            if ((int)level < depth && sp.SubElements > 0 && !(sp.Flags & DEBUG_SYMBOL_EXPANDED)) {
                g->ExpandSymbol(i, TRUE);
                g->GetNumberSymbols(&count);
            }
        }
    }
    json arr = json::array();
    for (ULONG i = 0; i < count && i < max; i++) {
        wchar_t name[512] = {}, type[512] = {}, value[2048] = {};
        g->GetSymbolNameWide(i, name, ARRAYSIZE(name), nullptr);
        g->GetSymbolTypeNameWide(i, type, ARRAYSIZE(type), nullptr);
        HRESULT vh = g->GetSymbolValueTextWide(i, value, ARRAYSIZE(value), nullptr);
        DEBUG_SYMBOL_PARAMETERS sp = {};
        g->GetSymbolParameters(i, 1, &sp);
        json e = {{"name", to_utf8(name)}, {"type", to_utf8(type)}};
        e["value"] = SUCCEEDED(vh) ? trim(to_utf8(value)) : std::string("<unavailable>");
        ULONG level = sp.Flags & DEBUG_SYMBOL_EXPANSION_LEVEL_MASK;
        if (level) e["depth"] = level;
        if (sp.Flags & DEBUG_SYMBOL_IS_ARGUMENT) e["kind"] = "argument";
        else if (sp.Flags & DEBUG_SYMBOL_IS_LOCAL) e["kind"] = "local";
        if (sp.SubElements && !(sp.Flags & DEBUG_SYMBOL_EXPANDED)) e["children"] = sp.SubElements;
        arr.push_back(e);
    }
    g->Release();
    symbols_->ResetScope();
    HandlerResult h;
    h.result = {{"frame", frame}, {"locals", arr}};
    if (count > max) h.result["truncated"] = count - max;
    return h;
}

HandlerResult Host::h_read_memory(const json& p) {
    need_stopped_target(this, has_target());
    if (!p.contains("address")) throw_rpc("bad_params", "address is required");
    uint64_t addr = eval_u64(p["address"], "address");
    ULONG size = p.value("size", 128u);
    if (size < 1) size = 1;
    if (size > 65536) size = 65536;
    std::string fmt = p.value("format", std::string("hex"));

    std::vector<uint8_t> b(size);
    ULONG got = 0;
    if (FAILED(data_->ReadVirtual(addr, b.data(), size, &got)) || got != size) {
        got = 0;
        while (got < size) {
            uint64_t cur = addr + got;
            ULONG chunk = (ULONG)std::min<uint64_t>(size - got, 0x1000 - (cur & 0xfff));
            ULONG n = 0;
            if (FAILED(data_->ReadVirtual(cur, b.data() + got, chunk, &n)) || n == 0) break;
            got += n;
            if (n < chunk) break;
        }
    }
    if (got == 0) throw_rpc("memory_not_accessible", "memory at " + hex(addr) + " is not readable");
    b.resize(got);

    HandlerResult h;
    h.result = {{"address", hex(addr)}, {"bytes_read", got}};
    if (got < size) h.result["requested"] = size;
    char t[64];
    if (fmt == "hex") {
        json lines = json::array();
        for (ULONG off = 0; off < got; off += 16) {
            std::string line;
            snprintf(t, sizeof t, "%016llx  ", (unsigned long long)(addr + off));
            line += t;
            std::string ascii;
            for (ULONG j = 0; j < 16; j++) {
                if (off + j < got) {
                    snprintf(t, sizeof t, "%02x%s", b[off + j], j == 7 ? "-" : " ");
                    line += t;
                    unsigned char c = b[off + j];
                    ascii += (c >= 0x20 && c < 0x7f) ? (char)c : '.';
                } else {
                    line += "   ";
                }
            }
            lines.push_back(line + " " + ascii);
        }
        h.result["lines"] = lines;
    } else if (fmt == "bytes") {
        std::string s;
        for (auto c : b) {
            snprintf(t, sizeof t, "%02x", c);
            s += t;
        }
        h.result["hex"] = s;
    } else if (fmt == "qwords" || fmt == "dwords" || fmt == "words" || fmt == "pointers") {
        size_t w = fmt == "qwords" ? 8 : fmt == "dwords" ? 4 : fmt == "words" ? 2 : 0;
        if (fmt == "pointers") w = control_->IsPointer64Bit() == S_OK ? 8 : 4;
        json arr = json::array();
        for (size_t off = 0; off + w <= b.size(); off += w) {
            uint64_t v = 0;
            memcpy(&v, b.data() + off, w);
            if (fmt == "pointers") {
                json e = {{"address", hex(addr + off)}, {"value", hex(v)}};
                uint64_t disp = 0;
                std::string s = name_at(v, &disp);
                if (!s.empty()) e["symbol"] = disp ? s + "+" + hex(disp) : s;
                arr.push_back(e);
            } else {
                arr.push_back(hex(v));
            }
        }
        h.result["values"] = arr;
    } else if (fmt == "ascii") {
        std::string s;
        for (auto c : b) {
            if (!c) break;
            s += (char)c;
        }
        h.result["string"] = s;
    } else if (fmt == "utf16") {
        std::wstring s;
        for (size_t i = 0; i + 1 < b.size(); i += 2) {
            wchar_t c = (wchar_t)(b[i] | (b[i + 1] << 8));
            if (!c) break;
            s += c;
        }
        h.result["string"] = to_utf8(s);
    } else {
        throw_rpc("bad_params", "format must be hex, bytes, qwords, dwords, words, pointers, ascii or utf16");
    }
    return h;
}

HandlerResult Host::h_disassemble(const json& p) {
    need_stopped_target(this, has_target());
    uint64_t off = eval_u64(p.contains("address") ? p["address"] : json("@$ip"), "address");
    int count = p.value("count", 16);
    if (count < 1) count = 1;
    if (count > 500) count = 500;
    uint64_t ip = current_ip();
    json arr = json::array();
    for (int i = 0; i < count; i++) {
        uint64_t disp = 1;
        std::string sym = name_at(off, &disp);
        wchar_t buf[1024];
        ULONG64 end = 0;
        if (FAILED(control_->DisassembleWide(off, 0, buf, ARRAYSIZE(buf), nullptr, &end)) || end <= off) break;
        json e = {{"address", hex(off)}, {"text", trim(to_utf8(buf))}};
        if (!sym.empty() && disp == 0) e["label"] = sym;
        if (off == ip) e["current"] = true;
        arr.push_back(e);
        off = end;
    }
    HandlerResult h;
    h.result = {{"instructions", arr}};
    return h;
}

HandlerResult Host::h_evaluate(const json& p) {
    std::string expr = p.value("expression", std::string());
    if (trim(expr).empty()) throw_rpc("bad_params", "expression is required");
    DEBUG_VALUE v = {};
    ULONG rem = 0;
    std::wstring w = to_wide(expr);
    HRESULT hr = control_->EvaluateWide(w.c_str(), DEBUG_VALUE_INVALID, &v, &rem);
    if (FAILED(hr)) throw_rpc("bad_expression", "could not evaluate '" + expr + "'", hr);
    HandlerResult h;
    h.result = {{"expression", expr}, {"type", value_type_name(v.Type)}, {"value", fmt_value(v)}};
    uint64_t iv = 0;
    if (value_is_int(v, &iv)) {
        h.result["decimal"] = std::to_string(iv);
        if (has_target() && !is_running()) {
            uint64_t disp = 0;
            std::string s = name_at(iv, &disp);
            if (!s.empty()) h.result["symbol"] = disp ? s + "+" + hex(disp) : s;
        }
    }
    if (rem < w.size()) h.result["unparsed"] = to_utf8(w.substr(rem));
    return h;
}

HandlerResult Host::h_events(const json& p) {
    HandlerResult h;
    h.result = events_result(p);
    return h;
}

// ---------------------------------------------------------------------------
// Handlers: breakpoints

json Host::bp_info(IDebugBreakpoint2* bp) {
    ULONG id = 0, type = 0, proc = 0, flags = 0;
    bp->GetId(&id);
    bp->GetType(&type, &proc);
    bp->GetFlags(&flags);
    json j = {{"id", id},
              {"kind", type == DEBUG_BREAKPOINT_CODE ? "code" : "data"},
              {"enabled", (flags & DEBUG_BREAKPOINT_ENABLED) != 0}};
    if (flags & DEBUG_BREAKPOINT_ONE_SHOT) j["one_shot"] = true;
    if (flags & DEBUG_BREAKPOINT_DEFERRED) j["deferred"] = true;
    wchar_t expr[2048] = {};
    if (SUCCEEDED(bp->GetOffsetExpressionWide(expr, ARRAYSIZE(expr), nullptr)) && expr[0]) j["expression"] = to_utf8(expr);
    ULONG64 off = 0;
    if (SUCCEEDED(bp->GetOffset(&off))) {
        json loc = location_at(off);
        j["address"] = loc["ip"];
        if (loc.contains("symbol")) j["symbol"] = loc["symbol"];
        if (loc.contains("file")) {
            j["file"] = loc["file"];
            j["line"] = loc["line"];
        }
    }
    if (type == DEBUG_BREAKPOINT_DATA) {
        ULONG size = 0, access = 0;
        if (SUCCEEDED(bp->GetDataParameters(&size, &access))) {
            j["size"] = size;
            // Same vocabulary as bp_set's kind. DEBUG_BREAK_READ triggers on reads and writes.
            std::string k, a;
            if (access & DEBUG_BREAK_EXECUTE) k = a = "execute";
            else if (access & DEBUG_BREAK_READ) k = "access", a = "read or write";
            else if (access & DEBUG_BREAK_WRITE) k = a = "write";
            else if (access & DEBUG_BREAK_IO) k = a = "io";
            j["kind"] = k;
            j["triggers_on"] = a;
        }
    }
    auto m = bp_meta_.find(id);
    if (m != bp_meta_.end()) {
        if (!m->second.location.empty()) j["location"] = m->second.location;
        if (!m->second.condition.empty()) j["condition"] = m->second.condition;
        if (!m->second.command.empty()) j["command"] = m->second.command;
        if (!m->second.resolution.empty()) j["resolution"] = m->second.resolution;
    } else {
        wchar_t cmd[2048] = {};
        if (SUCCEEDED(bp->GetCommandWide(cmd, ARRAYSIZE(cmd), nullptr)) && cmd[0]) j["command"] = to_utf8(cmd);
    }
    ULONG pass = 0, curpass = 0;
    if (SUCCEEDED(bp->GetPassCount(&pass)) && pass > 1) {
        j["pass_count"] = pass;
        if (SUCCEEDED(bp->GetCurrentPassCount(&curpass))) j["passes_remaining"] = curpass;
    }
    ULONG mt = 0;
    if (bp->GetMatchThreadId(&mt) == S_OK) j["thread"] = mt;
    j["hits"] = bp_hits_.count(id) ? bp_hits_[id] : 0;
    return j;
}

// Address of an exported function, read from the module's export table in target memory.
// Forwarded exports return nothing.
std::optional<uint64_t> Host::export_address(const std::string& mod, const std::string& name, uint64_t base) {
    if (!base) {
        ULONG idx = 0;
        ULONG64 b = 0;
        if (FAILED(symbols_->GetModuleByModuleNameWide(to_wide(mod).c_str(), 0, &idx, &b))) return std::nullopt;
        base = b;
    }
    auto rd = [&](uint64_t addr, void* buf, ULONG n) {
        ULONG got = 0;
        return SUCCEEDED(data_->ReadVirtual(addr, buf, n, &got)) && got == n;
    };
    IMAGE_DOS_HEADER dos;
    if (!rd(base, &dos, sizeof dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return std::nullopt;
    uint64_t nt = base + (uint32_t)dos.e_lfanew;
    DWORD sig = 0;
    WORD magic = 0;
    if (!rd(nt, &sig, 4) || sig != IMAGE_NT_SIGNATURE) return std::nullopt;
    uint64_t opt = nt + 4 + sizeof(IMAGE_FILE_HEADER);
    if (!rd(opt, &magic, 2)) return std::nullopt;
    uint64_t dd = opt + (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)
                                                                : offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory));
    IMAGE_DATA_DIRECTORY dir;
    if (!rd(dd, &dir, sizeof dir) || !dir.VirtualAddress || !dir.Size) return std::nullopt;
    IMAGE_EXPORT_DIRECTORY ed;
    if (!rd(base + dir.VirtualAddress, &ed, sizeof ed) || !ed.NumberOfNames || ed.NumberOfNames > 200000)
        return std::nullopt;
    std::vector<DWORD> names(ed.NumberOfNames);
    std::vector<WORD> ords(ed.NumberOfNames);
    if (!rd(base + ed.AddressOfNames, names.data(), (ULONG)(names.size() * 4)) ||
        !rd(base + ed.AddressOfNameOrdinals, ords.data(), (ULONG)(ords.size() * 2)))
        return std::nullopt;
    size_t lo = 0, hi = names.size();  // the name table is sorted
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        char buf[512] = {};
        ULONG len = 0;
        if (FAILED(data_->ReadMultiByteStringVirtual(base + names[mid], sizeof buf, buf, sizeof buf, &len)))
            return std::nullopt;
        int c = strcmp(name.c_str(), buf);
        if (c == 0) {
            DWORD rva = 0;
            if (!rd(base + ed.AddressOfFunctions + 4ull * ords[mid], &rva, 4)) return std::nullopt;
            if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) return std::nullopt;  // forwarder
            return base + rva;
        }
        if (c < 0) hi = mid;
        else lo = mid + 1;
    }
    return std::nullopt;
}

// For a plain "module!name": the address a breakpoint should use when the name is ambiguous.
// Sets *chosen (0 = keep the engine's choice). Returns details, or null for other expressions.
json Host::resolve_plain_symbol(const std::string& loc, uint64_t* chosen) {
    *chosen = 0;
    static const std::regex re(R"(^([A-Za-z0-9_.\-]+)!([A-Za-z_?@$][A-Za-z0-9_?@$:<>~]*)$)");
    std::smatch m;
    if (!std::regex_match(loc, m, re)) return nullptr;
    std::string mod = m[1], name = m[2];
    json info = {{"module", mod}, {"name", name}};
    ULONG idx = 0;
    ULONG64 base = 0;
    if (FAILED(symbols_->GetModuleByModuleNameWide(to_wide(mod).c_str(), 0, &idx, &base))) {
        info["pending"] = true;  // re-checked in on_module_load
        return info;
    }
    auto after_bang = [](const std::string& s) {
        auto b = s.find('!');
        return lower(b == std::string::npos ? s : s.substr(b + 1));
    };
    std::vector<uint64_t> cands;
    ULONG64 handle = 0;
    if (SUCCEEDED(symbols_->StartSymbolMatchWide(to_wide(loc + "*").c_str(), &handle))) {
        wchar_t nb[1024];
        ULONG64 off = 0;
        for (int i = 0; i < 4000 && SUCCEEDED(symbols_->GetNextSymbolMatchWide(handle, nb, ARRAYSIZE(nb), nullptr, &off));
             i++) {
            if (after_bang(to_utf8(nb)) != lower(name)) continue;
            if (std::find(cands.begin(), cands.end(), off) == cands.end()) cands.push_back(off);
        }
        symbols_->EndSymbolMatch(handle);
    }
    // A real function start carries this name at displacement 0; inline call sites and folded
    // stubs resolve to some other name there.
    std::vector<uint64_t> starts;
    json cj = json::array();
    for (uint64_t c : cands) {
        uint64_t d = 0;
        std::string at = name_at(c, &d);
        bool start = d == 0 && after_bang(at) == lower(name);
        if (start) starts.push_back(c);
        cj.push_back({{"address", hex(c)}, {"symbol_at_address", d ? at + "+" + hex(d) : at}});
    }
    if (cands.size() > 1) info["candidates"] = cj;
    if (auto exp = export_address(mod, name, base)) {
        *chosen = *exp;
        info["resolution"] = "export";
    } else if (starts.size() == 1) {
        *chosen = starts[0];
        info["resolution"] = "only_function_start";
    } else if (starts.size() > 1) {
        // Still ambiguous: identical-code-folded copies carry many names at one address.
        ULONG best_n = ULONG_MAX;
        for (uint64_t c : starts) {
            ULONG n = 0;
            symbols_->GetSymbolEntriesByOffset(c, 0, nullptr, nullptr, 0, &n);
            if (n < best_n) best_n = n, *chosen = c;
        }
        info["resolution"] = "fewest_names_at_address";
        info["warning"] = "several functions are named '" + loc + "'; picked " + hex(*chosen) +
                          ". Check the candidates and set the address directly if this is wrong.";
    }
    if (cands.size() <= 1 && info.value("resolution", std::string()) != "export") *chosen = 0;
    return info;
}

ULONG Host::on_module_load(const std::string& module, const std::string& image, ULONG64 base) {
    std::string mod = lower(module);
    // Deferred plain-symbol breakpoints: bind them to the export, not the engine's first match.
    for (auto& [id, meta] : bp_meta_) {
        if (meta.resolve_module.empty() || lower(meta.resolve_module) != mod) continue;
        IDebugBreakpoint2* bp = nullptr;
        if (SUCCEEDED(control_->GetBreakpointById2(id, &bp)) && bp) {
            if (auto exp = export_address(module, meta.resolve_name, base)) {
                bp->SetOffsetExpressionWide(to_wide(hex(*exp)).c_str());
                meta.resolution = "export (bound when " + module + " loaded)";
            }
        }
        meta.resolve_module.clear();
    }
    auto glob = [](const std::string& pat, const std::string& s) {
        // '*' and '?' wildcards, case-insensitive (both already lower-case)
        size_t p = 0, i = 0, star = std::string::npos, mark = 0;
        while (i < s.size()) {
            if (p < pat.size() && (pat[p] == '?' || pat[p] == s[i])) p++, i++;
            else if (p < pat.size() && pat[p] == '*') star = p++, mark = i;
            else if (star != std::string::npos) p = star + 1, i = ++mark;
            else return false;
        }
        while (p < pat.size() && pat[p] == '*') p++;
        return p == pat.size();
    };
    std::string file = lower(image);
    auto slash = file.find_last_of("\\/");
    if (slash != std::string::npos) file = file.substr(slash + 1);
    for (const auto& pat : load_breaks_) {
        if (glob(pat, mod) || glob(pat, file)) return DEBUG_STATUS_BREAK;
    }
    return DEBUG_STATUS_NO_CHANGE;
}

HandlerResult Host::h_break_on_load(const json& p) {
    if (p.value("clear", false)) load_breaks_.clear();
    if (p.contains("modules")) {
        if (!p["modules"].is_array()) throw_rpc("bad_params", "modules must be a list of module names");
        for (const auto& m : p["modules"]) {
            std::string s = lower(trim(m.get<std::string>()));
            if (!s.empty() && std::find(load_breaks_.begin(), load_breaks_.end(), s) == load_breaks_.end())
                load_breaks_.push_back(s);
        }
    }
    HandlerResult h;
    h.result = {{"break_on_load", load_breaks_}};
    if (!load_breaks_.empty())
        h.result["hint"] = "The target stops (reason load_module) when a module whose name or file name matches "
                           "one of these patterns loads. '*' and '?' work; 'myaddin' matches myaddin.dll.";
    return h;
}

HandlerResult Host::h_bp_set(const json& p) {
    need_stopped_target(this, has_target());
    if (noninvasive_) throw_rpc("noninvasive", "this is a noninvasive attach: the process cannot be resumed, stepped or given breakpoints. Use detach, or attach again without noninvasive.");
    std::string loc = p.value("location", std::string());
    if (trim(loc).empty()) throw_rpc("bad_params", "location is required (module!function, address, or `file.cpp:42`)");
    std::string kind = p.value("kind", std::string("code"));
    std::string cond = trim(p.value("condition", std::string()));
    std::string user_cmd = trim(p.value("command", std::string()));

    IDebugBreakpoint2* bp = nullptr;
    if (kind == "code") {
        CHK(control_->AddBreakpoint2(DEBUG_BREAKPOINT_CODE, DEBUG_ANY_ID, &bp), "add breakpoint");
    } else if (kind == "write" || kind == "read" || kind == "access" || kind == "execute") {
        CHK(control_->AddBreakpoint2(DEBUG_BREAKPOINT_DATA, DEBUG_ANY_ID, &bp), "add data breakpoint");
        ULONG size = p.value("size", kind == "execute" ? 1u : 4u);
        ULONG access = kind == "write" ? DEBUG_BREAK_WRITE : kind == "execute" ? DEBUG_BREAK_EXECUTE : DEBUG_BREAK_READ;
        HRESULT hr = bp->SetDataParameters(size, access);
        if (FAILED(hr)) {
            control_->RemoveBreakpoint2(bp);
            throw_rpc("bad_params", "invalid data breakpoint size (use 1, 2, 4 or 8, aligned)", hr);
        }
    } else {
        throw_rpc("bad_params", "kind must be code, write, read, access or execute");
    }
    HRESULT hr = bp->SetOffsetExpressionWide(to_wide(loc).c_str());
    if (FAILED(hr)) {
        control_->RemoveBreakpoint2(bp);
        throw_rpc("bad_location", "could not set a breakpoint at '" + loc + "'", hr);
    }
    // A plain module!name can match several addresses (identical-code-folded stubs, inline call
    // sites, duplicate public symbols). The engine takes the first; pick the real function.
    uint64_t chosen = 0;
    json resolution = kind == "code" ? resolve_plain_symbol(trim(loc), &chosen) : json();
    std::string resolution_text;
    ULONG f0 = 0;
    bp->GetFlags(&f0);
    bool deferred = (f0 & DEBUG_BREAKPOINT_DEFERRED) != 0;
    if (chosen) {
        ULONG64 engine_addr = 0;
        if (deferred) {
            // A deferred breakpoint keeps re-evaluating its symbolic expression, so SetOffset would
            // not stick. Bind it to the address itself.
            bp->SetOffsetExpressionWide(to_wide(hex(chosen)).c_str());
            resolution["bound_by"] = "export table (the module's symbols do not resolve yet)";
        } else if (SUCCEEDED(bp->GetOffset(&engine_addr)) && engine_addr != chosen) {
            bp->SetOffset(chosen);
            resolution["corrected_from"] = hex(engine_addr);
        }
        resolution_text = resolution.value("resolution", std::string());
    } else if (deferred) {
        // Deferred is only safe while the module is absent. If it is already mapped (typically a
        // stop at its own load event, before its symbols resolve), the engine re-evaluates the
        // expression on every resume, fails, and will not run the target at all.
        static const std::regex mod_re(R"(^\s*([A-Za-z0-9_.\-]+)!)");
        std::smatch mm;
        std::string t = trim(loc);
        ULONG idx = 0;
        ULONG64 base = 0;
        if (std::regex_search(t, mm, mod_re) &&
            SUCCEEDED(symbols_->GetModuleByModuleNameWide(to_wide(mm[1].str()).c_str(), 0, &idx, &base))) {
            control_->RemoveBreakpoint2(bp);
            throw_rpc("bad_location",
                      "module " + mm[1].str() + " is loaded but '" + t + "' does not resolve yet (this happens at "
                      "the module's own load event, before its symbols are usable). A breakpoint left like this "
                      "would stop the target from resuming, so none was set. Use an exported function name, or "
                      "go once more (for example to another break_on_load module or an exported function) and "
                      "set it then.");
        }
    }
    std::string full_cmd = user_cmd;
    if (!cond.empty()) full_cmd = ".if (" + cond + ") { " + user_cmd + " } .else { gc }";
    if (!full_cmd.empty()) CHK(bp->SetCommandWide(to_wide(full_cmd).c_str()), "set breakpoint command");
    ULONG flags = DEBUG_BREAKPOINT_ENABLED;
    if (p.value("one_shot", false)) flags |= DEBUG_BREAKPOINT_ONE_SHOT;
    bp->AddFlags(flags);
    ULONG passes = p.value("pass_count", 0u);
    if (passes > 1) bp->SetPassCount(passes);
    if (p.contains("thread") || p.contains("tid")) {
        bool spec = false;
        ULONG t = resolve_thread(p, &spec);
        bp->SetMatchThreadId(t);
    }
    ULONG id = 0;
    bp->GetId(&id);
    bp_meta_[id] = {loc, cond, user_cmd};
    bp_meta_[id].resolution = resolution_text;
    if (resolution.is_object() && resolution.value("pending", false)) {
        bp_meta_[id].resolve_module = resolution.value("module", std::string());
        bp_meta_[id].resolve_name = resolution.value("name", std::string());
    }
    bp_hits_[id] = 0;  // ids are reused after removal
    HandlerResult h;
    h.result = {{"breakpoint", bp_info(bp)}};
    if (resolution.is_object() && (resolution.contains("candidates") || resolution.contains("corrected_from") ||
                                    resolution.contains("bound_by"))) {
        resolution.erase("pending");
        h.result["resolution"] = resolution;
    }
    ULONG64 addr = 0;
    if (kind == "code" && SUCCEEDED(bp->GetOffset(&addr))) {
        // An int 3 in the middle of an instruction corrupts the program. Walk the function from its
        // start and make sure we land exactly on the breakpoint address.
        uint64_t disp = 0;
        if (!name_at(addr, &disp).empty() && disp > 0 && disp < 0x10000) {
            uint64_t cur = addr - disp;
            while (cur < addr) {
                wchar_t buf[256];
                ULONG64 end = 0;
                if (FAILED(control_->DisassembleWide(cur, 0, buf, ARRAYSIZE(buf), nullptr, &end)) || end <= cur) break;
                cur = end;
            }
            if (cur != addr) {
                bp->RemoveFlags(DEBUG_BREAKPOINT_ENABLED);
                h.result["breakpoint"]["enabled"] = false;
                h.result["warning"] = "address " + hex(addr) + " is not on an instruction boundary (decoding from the "
                                      "function start gives " + hex(cur) + "); the breakpoint was created DISABLED "
                                      "to avoid corrupting code. Use a function name or `file.cpp:line`, or check "
                                      "with disassemble(), then bp_enable if you are sure.";
            }
        }
    }
    ULONG bflags = 0;
    bp->GetFlags(&bflags);
    if (bflags & DEBUG_BREAKPOINT_DEFERRED)
        h.result["hint"] = "Breakpoint is deferred: the location does not resolve yet. It binds automatically "
                           "when the module loads; check the spelling (module!function) if it never hits.";
    return h;
}

HandlerResult Host::h_bp_list(const json&) {
    need_stopped_target(this, has_target());
    ULONG n = 0;
    CHK(control_->GetNumberBreakpoints(&n), "count breakpoints");
    json arr = json::array();
    for (ULONG i = 0; i < n; i++) {
        IDebugBreakpoint2* bp = nullptr;
        if (SUCCEEDED(control_->GetBreakpointByIndex2(i, &bp)) && bp) arr.push_back(bp_info(bp));
    }
    HandlerResult h;
    h.result = {{"breakpoints", arr}};
    return h;
}

HandlerResult Host::h_bp_remove(const json& p) {
    need_stopped_target(this, has_target());
    std::vector<ULONG> ids;
    bool all = p.contains("id") && p["id"].is_string() && p["id"].get<std::string>() == "all";
    if (all) {
        ULONG n = 0;
        control_->GetNumberBreakpoints(&n);
        for (ULONG i = 0; i < n; i++) {
            IDebugBreakpoint2* bp = nullptr;
            ULONG id = 0;
            if (SUCCEEDED(control_->GetBreakpointByIndex2(i, &bp)) && bp && SUCCEEDED(bp->GetId(&id))) ids.push_back(id);
        }
    } else if (p.contains("id") && p["id"].is_number()) {
        ids.push_back(p["id"].get<ULONG>());
    } else if (p.contains("ids") && p["ids"].is_array()) {
        for (auto& v : p["ids"]) ids.push_back(v.get<ULONG>());
    } else {
        throw_rpc("bad_params", "id (number or \"all\") or ids (array) is required");
    }
    json removed = json::array(), missing = json::array();
    for (ULONG id : ids) {
        IDebugBreakpoint2* bp = nullptr;
        if (FAILED(control_->GetBreakpointById2(id, &bp)) || !bp) {
            missing.push_back(id);
            continue;
        }
        control_->RemoveBreakpoint2(bp);
        bp_meta_.erase(id);
        bp_hits_.erase(id);
        removed.push_back(id);
    }
    HandlerResult h;
    h.result = {{"removed", removed}};
    if (!missing.empty()) h.result["not_found"] = missing;
    return h;
}

HandlerResult Host::h_bp_enable(const json& p) {
    need_stopped_target(this, has_target());
    if (!p.contains("id") || !p["id"].is_number()) throw_rpc("bad_params", "id is required");
    ULONG id = p["id"].get<ULONG>();
    bool enabled = p.value("enabled", true);
    IDebugBreakpoint2* bp = nullptr;
    HRESULT hr = control_->GetBreakpointById2(id, &bp);
    if (FAILED(hr) || !bp) throw_rpc("not_found", "no breakpoint with id " + std::to_string(id), hr);
    if (enabled) bp->AddFlags(DEBUG_BREAKPOINT_ENABLED);
    else bp->RemoveFlags(DEBUG_BREAKPOINT_ENABLED);
    HandlerResult h;
    h.result = {{"breakpoint", bp_info(bp)}};
    return h;
}
