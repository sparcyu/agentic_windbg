// dbghost: one DbgEng debugging session driven by line-delimited JSON over stdio.
#pragma once

#include <memory>

#include "common.h"

class Host;
class UiaService;

class OutputCallbacks final : public IDebugOutputCallbacksWide {
public:
    explicit OutputCallbacks(Host* h) : h_(h) {}
    STDMETHOD(QueryInterface)(REFIID iid, PVOID* out) override;
    STDMETHOD_(ULONG, AddRef)() override { return 2; }
    STDMETHOD_(ULONG, Release)() override { return 1; }
    STDMETHOD(Output)(ULONG mask, PCWSTR text) override;

private:
    Host* h_;
};

class EventCallbacks final : public DebugBaseEventCallbacksWide {
public:
    explicit EventCallbacks(Host* h) : h_(h) {}
    STDMETHOD_(ULONG, AddRef)() override { return 2; }
    STDMETHOD_(ULONG, Release)() override { return 1; }
    STDMETHOD(GetInterestMask)(PULONG mask) override;
    STDMETHOD(Breakpoint)(PDEBUG_BREAKPOINT2 bp) override;
    STDMETHOD(Exception)(PEXCEPTION_RECORD64 rec, ULONG first_chance) override;
    STDMETHOD(CreateThread)(ULONG64 handle, ULONG64 data_offset, ULONG64 start_offset) override;
    STDMETHOD(ExitThread)(ULONG exit_code) override;
    STDMETHOD(CreateProcess)(ULONG64 image_file_handle, ULONG64 handle, ULONG64 base, ULONG size,
                             PCWSTR module_name, PCWSTR image_name, ULONG checksum, ULONG timestamp,
                             ULONG64 initial_thread_handle, ULONG64 thread_data_offset,
                             ULONG64 start_offset) override;
    STDMETHOD(ExitProcess)(ULONG exit_code) override;
    STDMETHOD(LoadModule)(ULONG64 image_file_handle, ULONG64 base, ULONG size, PCWSTR module_name,
                          PCWSTR image_name, ULONG checksum, ULONG timestamp) override;
    STDMETHOD(UnloadModule)(PCWSTR image_base_name, ULONG64 base) override;
    STDMETHOD(SystemError)(ULONG error, ULONG level) override;

private:
    Host* h_;
};

struct Request {
    uint64_t seq = 0;  // internal, unique per request
    json id;
    std::string method;
    json params;
};

// What a handler hands back to the dispatcher.
struct HandlerResult {
    json result = json::object();
    bool include_output = false;  // put captured engine output into result["output"]
    bool quiet = false;           // drop engine chatter (launch/attach banners) from the response
    int64_t wait_ms = 0;          // if the target is running afterwards, wait this long for a stop
    // Called (on the engine thread) at the next stop. Return true if it resumed the target.
    std::function<bool(json& stop)> on_stop;
};

struct PendingWait {
    json id;
    std::string method;
    int64_t deadline = 0;
    int64_t started = 0;
    json base;
    std::string output;
    std::function<bool(json& stop)> on_stop;
    bool quiet = false;
};

struct EventRec {
    uint64_t seq = 0;
    int64_t time = 0;
    std::string type;
    json data;
};

struct BpMeta {
    std::string location;
    std::string condition;
    std::string command;
    std::string resolve_module;  // plain module!name still to be checked when its module loads
    std::string resolve_name;
    std::string resolution;      // how an ambiguous name was resolved
};

enum TargetState : int { TS_NO_TARGET = 0, TS_STARTING, TS_RUNNING, TS_BREAK, TS_EXITED };

class Host {
public:
    Host();
    ~Host();  // defined in host.cpp where UiaService is complete (unique_ptr member)
    int run(int argc, wchar_t** argv);

    // stdin reader thread
    void route(Request r);
    void write_message(const json& msg);

    // DbgEng callbacks (engine thread)
    void on_output(ULONG mask, PCWSTR text);
    void on_event(const std::string& type, json data);
    void on_breakpoint_hit(ULONG id);
    ULONG on_module_load(const std::string& module, const std::string& image, ULONG64 base);
    IDebugSystemObjects4* sysobj() { return sys_; }

private:
    using Handler = std::function<HandlerResult(const json&)>;

    // setup
    bool load_engine(const std::wstring& dir_override, std::string& err);
    void register_handlers();
    void apply_session_defaults(const json& p);

    // threads
    void engine_loop();
    void watchdog_loop();
    void post(Request r);
    bool unpost(uint64_t seq, Request* out);
    std::optional<Request> pop_request();
    void request_interrupt(bool active);

    // request handling (engine thread unless noted)
    void dispatch(Request& r);
    void handle_wait_request(Request& r, bool is_break);
    bool add_wait_if_running(const Request& r, int64_t default_ms);  // any thread
    void on_stopped(const json* forced = nullptr);
    void on_resume_failed(HRESULT hr);
    void on_target_gone(HRESULT hr);
    void expire_waits();                                             // watchdog thread
    json running_status();                                           // any thread
    json events_result(const json& p);                               // any thread
    void respond(const json& id, const json& result);                // any thread
    void respond_error(const json& id, const std::string& code, const std::string& message,
                       HRESULT hr = S_OK, const std::string& engine_output = std::string(),
                       const json& data = json());

    // state helpers (engine thread)
    bool is_running();
    bool has_target();
    void refresh_state();
    void begin_resume(const std::string& kind);
    json build_stop_report();
    json stop_reason(json& stop);
    json location_at(uint64_t ip, ULONG inline_ctx = 0, bool adjust_for_return = false);
    json current_location();
    json event_summary_locked(uint64_t since_seq);
    json target_info();
    std::string name_at(uint64_t addr, uint64_t* disp_out = nullptr, ULONG inline_ctx = 0);
    uint64_t eval_u64(const json& v, const char* what);
    ULONG resolve_thread(const json& p, bool* specified);
    uint64_t current_ip();
    json bp_info(IDebugBreakpoint2* bp);
    json end_session(const std::string& requested, bool closing);
    bool finish_if_exiting(HandlerResult& h);

    // handlers
    HandlerResult h_hello(const json& p);
    HandlerResult h_launch(const json& p);
    HandlerResult h_attach(const json& p);
    HandlerResult h_list_processes(const json& p);
    HandlerResult h_status(const json& p);
    HandlerResult h_go(const json& p);
    HandlerResult h_step(const json& p);
    HandlerResult h_run_to(const json& p);
    HandlerResult h_exec(const json& p);
    HandlerResult h_stack(const json& p);
    HandlerResult h_threads(const json& p);
    HandlerResult h_modules(const json& p);
    HandlerResult h_registers(const json& p);
    HandlerResult h_locals(const json& p);
    HandlerResult h_read_memory(const json& p);
    HandlerResult h_disassemble(const json& p);
    HandlerResult h_evaluate(const json& p);
    HandlerResult h_events(const json& p);
    HandlerResult h_bp_set(const json& p);
    HandlerResult h_break_on_load(const json& p);
    std::optional<uint64_t> export_address(const std::string& mod, const std::string& name, uint64_t base);
    json resolve_plain_symbol(const std::string& loc, uint64_t* chosen);
    HandlerResult h_bp_list(const json& p);
    HandlerResult h_bp_remove(const json& p);
    HandlerResult h_bp_enable(const json& p);
    HandlerResult h_detach(const json& p);
    HandlerResult h_terminate(const json& p);
    HandlerResult h_shutdown(const json& p);
    json hello_info();

    // engine
    HMODULE dbgeng_ = nullptr;
    std::wstring dbgeng_dir_;
    std::string dbgeng_version_;
    IDebugClient5* client_ = nullptr;
    IDebugControl5* control_ = nullptr;
    IDebugSymbols5* symbols_ = nullptr;
    IDebugSystemObjects4* sys_ = nullptr;
    IDebugRegisters2* regs_ = nullptr;
    IDebugDataSpaces4* data_ = nullptr;
    OutputCallbacks out_cb_;
    EventCallbacks ev_cb_;
    bool allow_shell_ = false;

    // protocol
    HANDLE out_ = INVALID_HANDLE_VALUE;
    std::mutex out_mu_;
    std::mutex q_mu_;
    std::condition_variable q_cv_;
    std::deque<Request> queue_;
    std::atomic<uint64_t> req_seq_{0};
    std::map<std::string, Handler> handlers_;

    // cross-thread flags
    std::atomic<bool> quit_{false};
    std::atomic<int> tstate_{TS_NO_TARGET};
    std::atomic<bool> interrupt_requested_{false};
    std::atomic<int64_t> exec_deadline_{0};
    std::atomic<bool> exec_timed_out_{false};
    std::atomic<ULONG> target_pid_{0};
    std::unique_ptr<UiaService> uia_;  // UI Automation; its threads start with the first ui_* request

    // engine-thread-only session state
    bool starting_ = false;
    bool initial_pending_ = false;
    bool launched_ = false;
    bool attached_ = false;
    bool noninvasive_ = false;
    bool kill_on_exit_ = true;
    bool session_configured_ = false;
    bool target_exited_ = false;
    bool last_stop_second_chance_ = false;
    bool last_stop_exit_ = false;
    std::string resume_kind_;
    uint64_t resume_seq_ = 0;
    uint64_t stop_event_seq_ = 0;
    bool capturing_ = false;
    TextBuf cap_{8u << 20, false};
    TextBuf cap_err_{64u << 10, false};
    std::map<ULONG, uint64_t> bp_hits_;
    std::map<ULONG, BpMeta> bp_meta_;
    std::vector<std::string> load_breaks_;
    int resume_failures_ = 0;  // consecutive WaitForEvent failures while trying to run  // module name patterns that stop the target when loaded

    // Shared with the reader/watchdog threads; guarded by state_mu_. The engine thread must
    // never hold state_mu_ while calling into DbgEng (callbacks take it too).
    std::mutex state_mu_;
    std::vector<PendingWait> waits_;
    std::deque<EventRec> events_;
    uint64_t ev_seq_ = 0;
    uint64_t ev_reported_ = 0;
    uint64_t ev_drained_ = 0;
    TextBuf async_{1u << 20, true};
    TextBuf debuggee_{256u << 10, true};
    json last_stop_;
    json unreported_stop_;
    json target_cache_;
    std::optional<ULONG> exit_code_;
    int64_t running_since_ = 0;
};
