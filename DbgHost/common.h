// Shared helpers for dbghost: string conversion, hex formatting, error type.
#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbgeng.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

#define DBGHOST_VERSION "0.1.0"
#define DBGHOST_PROTOCOL 1

// Error raised by a request handler. `code` is a short machine-readable slug
// (bad_params, target_running, no_target, engine_error, not_found, ...).
struct RpcError {
    std::string code;
    std::string message;
    HRESULT hr = S_OK;
    json data;  // optional extra fields for the error reply
};

[[noreturn]] void throw_rpc(const std::string& code, const std::string& message, HRESULT hr = S_OK);

std::string to_utf8(const wchar_t* w, size_t len = (size_t)-1);
inline std::string to_utf8(const std::wstring& w) { return to_utf8(w.c_str(), w.size()); }
std::wstring to_wide(const std::string& s);
std::string hex(uint64_t v);
std::string hr_text(HRESULT hr);
int64_t now_ms();
std::string trim(const std::string& s);
std::string lower(std::string s);
void log_line(const char* fmt, ...);

#define CHK(expr, what)                                       \
    do {                                                      \
        HRESULT _hr = (expr);                                 \
        if (FAILED(_hr)) throw_rpc("engine_error", (what), _hr); \
    } while (0)

// Bounded text buffer. keep_tail=true keeps the newest bytes, otherwise the oldest.
struct TextBuf {
    size_t cap;
    bool keep_tail;
    std::string s;
    size_t dropped = 0;

    TextBuf(size_t c, bool tail) : cap(c), keep_tail(tail) {}

    void add(const std::string& t) {
        if (keep_tail) {
            s += t;
            if (s.size() > cap) {
                size_t cut = s.size() - cap;
                s.erase(0, cut);
                dropped += cut;
            }
        } else {
            if (s.size() >= cap) {
                dropped += t.size();
                return;
            }
            size_t room = cap - s.size();
            if (t.size() > room) {
                s.append(t, 0, room);
                dropped += t.size() - room;
            } else {
                s += t;
            }
        }
    }

    // Returns contents (with a note if bytes were dropped) and clears.
    std::string take() {
        std::string r;
        if (dropped) {
            if (keep_tail)
                r = "[dbghost: " + std::to_string(dropped) + " earlier bytes dropped]\n" + s;
            else
                r = s + "\n[dbghost: " + std::to_string(dropped) + " further bytes dropped]\n";
        } else {
            r = std::move(s);
        }
        s.clear();
        dropped = 0;
        return r;
    }

    void clear() {
        s.clear();
        dropped = 0;
    }
    bool empty() const { return s.empty() && !dropped; }
};
