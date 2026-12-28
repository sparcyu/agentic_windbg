// UI Automation service implementation. See uia.h for the model.

#include "uia.h"

#include <uiautomation.h>
#include <wrl/client.h>

#include <condition_variable>
#include <mutex>
#include <thread>

using Microsoft::WRL::ComPtr;

namespace {

// ---- small helpers ---------------------------------------------------------------------

struct VariantGuard {
    VARIANT v;
    VariantGuard() { VariantInit(&v); }
    ~VariantGuard() { VariantClear(&v); }
    VariantGuard(const VariantGuard&) = delete;
    VariantGuard& operator=(const VariantGuard&) = delete;
};

struct BstrGuard {
    BSTR b = nullptr;
    explicit BstrGuard(const std::wstring& s) : b(SysAllocString(s.c_str())) {}
    ~BstrGuard() { if (b) SysFreeString(b); }
    BstrGuard(const BstrGuard&) = delete;
    BstrGuard& operator=(const BstrGuard&) = delete;
};

std::string bstr_to_utf8(BSTR b) {
    if (!b) return {};
    return to_utf8(b, SysStringLen(b));
}

// Map between UIA control-type ids and short names (e.g. 50000 <-> "button").
struct CtrlType { CONTROLTYPEID id; const char* name; };
const CtrlType kCtrlTypes[] = {
    {UIA_ButtonControlTypeId, "button"},         {UIA_CalendarControlTypeId, "calendar"},
    {UIA_CheckBoxControlTypeId, "checkbox"},      {UIA_ComboBoxControlTypeId, "combobox"},
    {UIA_EditControlTypeId, "edit"},              {UIA_HyperlinkControlTypeId, "hyperlink"},
    {UIA_ImageControlTypeId, "image"},            {UIA_ListItemControlTypeId, "listitem"},
    {UIA_ListControlTypeId, "list"},              {UIA_MenuControlTypeId, "menu"},
    {UIA_MenuBarControlTypeId, "menubar"},        {UIA_MenuItemControlTypeId, "menuitem"},
    {UIA_ProgressBarControlTypeId, "progressbar"},{UIA_RadioButtonControlTypeId, "radiobutton"},
    {UIA_ScrollBarControlTypeId, "scrollbar"},    {UIA_SliderControlTypeId, "slider"},
    {UIA_SpinnerControlTypeId, "spinner"},        {UIA_StatusBarControlTypeId, "statusbar"},
    {UIA_TabControlTypeId, "tab"},                {UIA_TabItemControlTypeId, "tabitem"},
    {UIA_TextControlTypeId, "text"},              {UIA_ToolBarControlTypeId, "toolbar"},
    {UIA_ToolTipControlTypeId, "tooltip"},        {UIA_TreeControlTypeId, "tree"},
    {UIA_TreeItemControlTypeId, "treeitem"},      {UIA_CustomControlTypeId, "custom"},
    {UIA_GroupControlTypeId, "group"},            {UIA_ThumbControlTypeId, "thumb"},
    {UIA_DataGridControlTypeId, "datagrid"},      {UIA_DataItemControlTypeId, "dataitem"},
    {UIA_DocumentControlTypeId, "document"},      {UIA_SplitButtonControlTypeId, "splitbutton"},
    {UIA_WindowControlTypeId, "window"},          {UIA_PaneControlTypeId, "pane"},
    {UIA_HeaderControlTypeId, "header"},          {UIA_HeaderItemControlTypeId, "headeritem"},
    {UIA_TableControlTypeId, "table"},            {UIA_TitleBarControlTypeId, "titlebar"},
    {UIA_SeparatorControlTypeId, "separator"},
};

std::string ctrl_type_name(CONTROLTYPEID id) {
    for (const auto& c : kCtrlTypes)
        if (c.id == id) return c.name;
    return "ctl_" + std::to_string(id);
}

// Accepts a short name ("button") or a raw id ("50000"); 0 = unspecified/unknown.
CONTROLTYPEID ctrl_type_from(const std::string& s) {
    if (s.empty()) return 0;
    std::string low = lower(s);
    for (const auto& c : kCtrlTypes)
        if (low == c.name) return c.id;
    try { return (CONTROLTYPEID)std::stoul(s); } catch (...) { return 0; }
}

HWND parse_hwnd(const json& p) {
    if (!p.contains("hwnd")) return nullptr;
    const json& h = p["hwnd"];
    unsigned long long v = 0;
    if (h.is_number_unsigned()) v = h.get<unsigned long long>();
    else if (h.is_number_integer()) v = (unsigned long long)h.get<long long>();
    else if (h.is_string()) {
        std::string s = trim(h.get<std::string>());
        try { v = std::stoull(s, nullptr, 0); } catch (...) { v = 0; }
    }
    return (HWND)(uintptr_t)v;
}

std::string window_text(HWND h) {
    wchar_t buf[512];
    int n = GetWindowTextW(h, buf, (int)std::size(buf));
    return n > 0 ? to_utf8(buf, (size_t)n) : std::string();
}

std::string window_class(HWND h) {
    wchar_t buf[256];
    int n = GetClassNameW(h, buf, (int)std::size(buf));
    return n > 0 ? to_utf8(buf, (size_t)n) : std::string();
}

// First visible top-level window owned by pid (for pid-addressed tree/invoke/set_value).
HWND main_window_of_pid(DWORD pid) {
    struct Ctx { DWORD pid; HWND best; } ctx{pid, nullptr};
    EnumWindows(
        [](HWND h, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<Ctx*>(lp);
            DWORD wp = 0;
            GetWindowThreadProcessId(h, &wp);
            if (wp == c->pid && IsWindowVisible(h) && GetWindow(h, GW_OWNER) == nullptr) {
                c->best = h;
                return FALSE;  // stop at the first match
            }
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&ctx));
    return ctx.best;
}

// ---- element description ---------------------------------------------------------------

json describe(IUIAutomationElement* el) {
    json j = json::object();
    CONTROLTYPEID ct = 0;
    if (SUCCEEDED(el->get_CurrentControlType(&ct))) j["control_type"] = ctrl_type_name(ct);
    BSTR b = nullptr;
    if (SUCCEEDED(el->get_CurrentName(&b)) && b) { j["name"] = bstr_to_utf8(b); SysFreeString(b); b = nullptr; }
    if (SUCCEEDED(el->get_CurrentAutomationId(&b)) && b) {
        std::string s = bstr_to_utf8(b); SysFreeString(b); b = nullptr;
        if (!s.empty()) j["automation_id"] = s;
    }
    if (SUCCEEDED(el->get_CurrentClassName(&b)) && b) {
        std::string s = bstr_to_utf8(b); SysFreeString(b); b = nullptr;
        if (!s.empty()) j["class"] = s;
    }
    BOOL flag = FALSE;
    if (SUCCEEDED(el->get_CurrentIsEnabled(&flag)) && !flag) j["enabled"] = false;
    if (SUCCEEDED(el->get_CurrentIsOffscreen(&flag)) && flag) j["offscreen"] = true;
    // value, if the element carries one
    ComPtr<IUIAutomationValuePattern> vp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
        BSTR vb = nullptr;
        if (SUCCEEDED(vp->get_CurrentValue(&vb)) && vb) { j["value"] = bstr_to_utf8(vb); SysFreeString(vb); }
        BOOL ro = FALSE;
        if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && ro) j["read_only"] = true;
    }
    ComPtr<IUIAutomationTogglePattern> tp;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(&tp))) && tp) {
        ToggleState ts = ToggleState_Indeterminate;
        if (SUCCEEDED(tp->get_CurrentToggleState(&ts)))
            j["toggle"] = ts == ToggleState_On ? "on" : ts == ToggleState_Off ? "off" : "indeterminate";
    }
    // which actions ui_invoke could take
    json actions = json::array();
    auto has = [&](PATTERNID id) {
        ComPtr<IUnknown> u;
        return SUCCEEDED(el->GetCurrentPatternAs(id, IID_PPV_ARGS(&u))) && u;
    };
    if (has(UIA_InvokePatternId)) actions.push_back("invoke");
    if (has(UIA_SelectionItemPatternId)) actions.push_back("select");
    if (has(UIA_TogglePatternId)) actions.push_back("toggle");
    if (has(UIA_ExpandCollapsePatternId)) actions.push_back("expand_collapse");
    if (has(UIA_ValuePatternId)) actions.push_back("set_value");
    if (!actions.empty()) j["actions"] = actions;
    return j;
}

// ---- operations (all run on the worker thread that owns `uia`) --------------------------

json op_windows(IUIAutomation*, const json& p, DWORD default_pid) {
    DWORD pid = p.value("pid", (unsigned long)default_pid);
    bool all = p.value("all", false);
    bool include_hidden = p.value("include_hidden", false);
    struct Ctx { DWORD pid; bool all; bool hidden; json* out; } ctx{pid, all, include_hidden, nullptr};
    json windows = json::array();
    ctx.out = &windows;
    EnumWindows(
        [](HWND h, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<Ctx*>(lp);
            DWORD wp = 0;
            GetWindowThreadProcessId(h, &wp);
            if (!c->all && c->pid && wp != c->pid) return TRUE;
            bool vis = IsWindowVisible(h);
            if (!c->hidden && !vis) return TRUE;
            json w = {{"hwnd", hex((uintptr_t)h)}, {"pid", wp}, {"title", window_text(h)},
                      {"class", window_class(h)}, {"visible", vis}};
            if (!IsWindowEnabled(h)) w["enabled"] = false;
            RECT r{};
            if (GetWindowRect(h, &r))
                w["rect"] = {{"left", r.left}, {"top", r.top}, {"right", r.right}, {"bottom", r.bottom}};
            c->out->push_back(std::move(w));
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&ctx));
    json r = {{"windows", windows}, {"count", windows.size()}};
    if (!all && pid) r["pid"] = pid;
    return r;
}

// Resolve the root element a tree/invoke/set_value call acts under: hwnd if given, else the
// pid's main window, else the default (target) pid's main window.
ComPtr<IUIAutomationElement> resolve_root(IUIAutomation* uia, const json& p, DWORD default_pid, HWND* out_hwnd) {
    HWND h = parse_hwnd(p);
    if (!h) {
        DWORD pid = p.value("pid", (unsigned long)default_pid);
        if (!pid) throw_rpc("bad_params", "give hwnd, or pid (defaults to the debug target when one is attached)");
        h = main_window_of_pid(pid);
        if (!h) throw_rpc("not_found", "no visible top-level window for pid " + std::to_string(pid) +
                                           " (is the target running and showing a window?)");
    }
    if (!IsWindow(h)) throw_rpc("not_found", "no such window: " + hex((uintptr_t)h));
    if (out_hwnd) *out_hwnd = h;
    ComPtr<IUIAutomationElement> el;
    HRESULT hr = uia->ElementFromHandle(h, &el);
    if (FAILED(hr) || !el) throw_rpc("ui_error", "ElementFromHandle failed for " + hex((uintptr_t)h), hr);
    return el;
}

void walk(IUIAutomationTreeWalker* walker, IUIAutomationElement* el, int depth, int max_depth,
          int& budget, json& node) {
    node = describe(el);
    if (depth >= max_depth || budget <= 0) {
        node["children_omitted"] = true;
        return;
    }
    json children = json::array();
    ComPtr<IUIAutomationElement> child;
    if (FAILED(walker->GetFirstChildElement(el, &child)) || !child) {
        if (!children.empty()) node["children"] = children;
        return;
    }
    while (child && budget > 0) {
        --budget;
        json cn;
        walk(walker, child.Get(), depth + 1, max_depth, budget, cn);
        children.push_back(std::move(cn));
        ComPtr<IUIAutomationElement> next;
        if (FAILED(walker->GetNextSiblingElement(child.Get(), &next))) break;
        child = next;
    }
    if (!children.empty()) node["children"] = children;
}

json op_tree(IUIAutomation* uia, const json& p, DWORD default_pid) {
    HWND h = nullptr;
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, &h);
    int max_depth = p.value("max_depth", 8);
    int budget = p.value("max_nodes", 2000);
    ComPtr<IUIAutomationTreeWalker> walker;
    HRESULT hr = p.value("raw", false) ? uia->get_RawViewWalker(&walker) : uia->get_ControlViewWalker(&walker);
    if (FAILED(hr) || !walker) throw_rpc("ui_error", "could not get a UIA tree walker", hr);
    json node;
    int start_budget = budget;
    walk(walker.Get(), root.Get(), 0, max_depth, budget, node);
    json r = {{"hwnd", hex((uintptr_t)h)}, {"root", node}};
    if (budget <= 0) r["truncated"] = true;
    r["nodes"] = start_budget - budget + 1;
    return r;
}

// Find one element under `root` by name / control_type / automation_id (all optional). With
// several matches, `index` selects one (default 0). Mirrors Resmon's FindFirst-by-conditions.
ComPtr<IUIAutomationElement> find_target(IUIAutomation* uia, IUIAutomationElement* root, const json& p) {
    std::vector<ComPtr<IUIAutomationCondition>> conds;
    CONTROLTYPEID ct = ctrl_type_from(p.value("control_type", std::string()));
    if (ct) {
        VariantGuard v; v.v.vt = VT_I4; v.v.lVal = ct;
        ComPtr<IUIAutomationCondition> c;
        if (SUCCEEDED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, v.v, &c))) conds.push_back(c);
    }
    std::string name = p.value("name", std::string());
    if (!name.empty()) {
        VariantGuard v; v.v.vt = VT_BSTR; v.v.bstrVal = SysAllocString(to_wide(name).c_str());  // freed by VariantClear
        ComPtr<IUIAutomationCondition> c;
        if (SUCCEEDED(uia->CreatePropertyCondition(UIA_NamePropertyId, v.v, &c))) conds.push_back(c);
    }
    std::string aid = p.value("automation_id", std::string());
    if (!aid.empty()) {
        VariantGuard v; v.v.vt = VT_BSTR; v.v.bstrVal = SysAllocString(to_wide(aid).c_str());  // freed by VariantClear
        ComPtr<IUIAutomationCondition> c;
        if (SUCCEEDED(uia->CreatePropertyCondition(UIA_AutomationIdPropertyId, v.v, &c))) conds.push_back(c);
    }
    ComPtr<IUIAutomationCondition> cond;
    if (conds.empty()) {
        uia->CreateTrueCondition(&cond);
    } else {
        cond = conds[0];
        for (size_t i = 1; i < conds.size(); ++i) {
            ComPtr<IUIAutomationCondition> both;
            if (SUCCEEDED(uia->CreateAndCondition(cond.Get(), conds[i].Get(), &both))) cond = both;
        }
    }
    int index = p.value("index", 0);
    if (index == 0) {
        ComPtr<IUIAutomationElement> found;
        root->FindFirst(TreeScope_Subtree, cond.Get(), &found);
        return found;
    }
    ComPtr<IUIAutomationElementArray> arr;
    if (FAILED(root->FindAll(TreeScope_Subtree, cond.Get(), &arr)) || !arr) return nullptr;
    int len = 0;
    arr->get_Length(&len);
    if (index < 0 || index >= len) return nullptr;
    ComPtr<IUIAutomationElement> el;
    arr->GetElement(index, &el);
    return el;
}

// Apply one action verb to an element. `text` carries the value for set_value. Returns the verb
// actually performed, or "" when none applied. Shared by ui_invoke and ui_walk_find (the latter
// reaches elements that condition-based find_target cannot see).
std::string apply_action(IUIAutomationElement* el, const std::string& want, const std::string& text) {
    if (want == "invoke") {
        ComPtr<IUIAutomationInvokePattern> ip;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(&ip))) && ip)
            if (SUCCEEDED(ip->Invoke())) return "invoke";
        return "";
    }
    if (want == "select") {
        ComPtr<IUIAutomationSelectionItemPattern> sp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(&sp))) && sp)
            if (SUCCEEDED(sp->Select())) return "select";
        return "";
    }
    if (want == "toggle") {
        ComPtr<IUIAutomationTogglePattern> tp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(&tp))) && tp)
            if (SUCCEEDED(tp->Toggle())) return "toggle";
        return "";
    }
    if (want == "expand" || want == "collapse") {
        ComPtr<IUIAutomationExpandCollapsePattern> ep;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(&ep))) && ep)
            if (SUCCEEDED(want == "expand" ? ep->Expand() : ep->Collapse())) return want;
        return "";
    }
    if (want == "set_value") {
        ComPtr<IUIAutomationValuePattern> vp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
            BOOL ro = FALSE;
            if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && ro) return "";
            el->SetFocus();
            BstrGuard b(to_wide(text));
            if (SUCCEEDED(vp->SetValue(b.b))) return "set_value";
        }
        return "";
    }
    if (want == "auto") {
        static const char* kAuto[] = {"invoke", "select", "toggle", "expand"};
        for (const char* v : kAuto) {
            std::string d = apply_action(el, v, text);
            if (!d.empty()) return d;
        }
    }
    return "";
}

json op_invoke(IUIAutomation* uia, const json& p, DWORD default_pid) {
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, nullptr);
    ComPtr<IUIAutomationElement> el = find_target(uia, root.Get(), p);
    if (!el) throw_rpc("not_found", "no control matched (name / control_type / automation_id) under that window");

    std::string want = lower(p.value("action", std::string("auto")));
    if (p.value("focus", false) || want == "focus") {
        el->SetFocus();
        if (want == "focus") return {{"action", "focus"}, {"element", describe(el.Get())}};
    }

    std::string did = apply_action(el.Get(), want, p.value("text", std::string()));
    if (did.empty())
        throw_rpc("unsupported", "the control does not support the requested action; see 'actions' from ui_tree");
    return {{"action", did}, {"element", describe(el.Get())}};
}

json op_set_value(IUIAutomation* uia, const json& p, DWORD default_pid) {
    if (!p.contains("text") || !p["text"].is_string())
        throw_rpc("bad_params", "text is required");
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, nullptr);
    ComPtr<IUIAutomationElement> el = find_target(uia, root.Get(), p);
    if (!el) throw_rpc("not_found", "no control matched (name / control_type / automation_id) under that window");
    ComPtr<IUIAutomationValuePattern> vp;
    if (FAILED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) || !vp)
        throw_rpc("unsupported", "the control has no ValuePattern; it cannot be set this way");
    BOOL ro = FALSE;
    if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && ro)
        throw_rpc("unsupported", "the control is read-only");
    el->SetFocus();
    BstrGuard b(to_wide(p["text"].get<std::string>()));
    HRESULT hr = vp->SetValue(b.b);
    if (FAILED(hr)) throw_rpc("ui_error", "ValuePattern.SetValue failed", hr);
    return {{"ok", true}, {"element", describe(el.Get())}};
}

// ---- walk-located operations ------------------------------------------------------------
//
// Condition-based searches (find_target) evaluate properties through the UIA condition engine,
// which cannot reach some actionable elements; the raw view exposes more. ui_walk_find locates
// an element by walking the RAW view tree (budget- and depth-bounded like op_tree) and then acts
// on it through the same apply_action verbs as ui_invoke.

void walk_find(IUIAutomationTreeWalker* walker, IUIAutomationElement* el, int depth, int max_depth,
               int& budget, const std::string& name, const std::string& aid,
               std::vector<ComPtr<IUIAutomationElement>>& hits) {
    if (budget <= 0) return;
    --budget;
    BSTR b = nullptr;
    if (!name.empty() && SUCCEEDED(el->get_CurrentName(&b)) && b) {
        std::string s = bstr_to_utf8(b);
        SysFreeString(b);
        b = nullptr;
        if (s == name) {
            hits.push_back(el);
            return;  // do not descend into a match's subtree
        }
    }
    if (!aid.empty() && SUCCEEDED(el->get_CurrentAutomationId(&b)) && b) {
        std::string s = bstr_to_utf8(b);
        SysFreeString(b);
        b = nullptr;
        if (s == aid) {
            hits.push_back(el);
            return;
        }
    }
    if (depth >= max_depth) return;
    ComPtr<IUIAutomationElement> child;
    if (FAILED(walker->GetFirstChildElement(el, &child)) || !child) return;
    do {
        walk_find(walker, child.Get(), depth + 1, max_depth, budget, name, aid, hits);
        ComPtr<IUIAutomationElement> next;
        if (FAILED(walker->GetNextSiblingElement(child.Get(), &next)) || !next) break;
        child = next;
    } while (budget > 0);
}

json op_walk_find(IUIAutomation* uia, const json& p, DWORD default_pid) {
    std::string name = p.value("name", std::string());
    std::string aid = p.value("automation_id", std::string());
    if (name.empty() && aid.empty())
        throw_rpc("bad_params", "ui_walk_find needs name and/or automation_id");
    HWND h = nullptr;
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, &h);
    int max_depth = p.value("max_depth", 14);
    int budget = p.value("max_nodes", 6000);
    int occurrence = p.value("occurrence", 0);
    ComPtr<IUIAutomationTreeWalker> walker;
    if (FAILED(uia->get_RawViewWalker(&walker)) || !walker)
        throw_rpc("ui_error", "could not get the raw-view walker");
    std::vector<ComPtr<IUIAutomationElement>> hits;
    int start_budget = budget;
    walk_find(walker.Get(), root.Get(), 0, max_depth, budget, name, aid, hits);
    if (occurrence < 0 || occurrence >= (int)hits.size())
        throw_rpc("not_found",
                  "no walk-visible element matched (name / automation_id) within the depth/budget");
    ComPtr<IUIAutomationElement> el = hits[occurrence];
    json r = {{"matched", describe(el.Get())},
              {"hits", (int)hits.size()},
              {"nodes", start_budget - budget + 1}};
    if (budget <= 0) r["truncated"] = true;
    std::string want = lower(p.value("action", std::string("none")));
    if (want != "none") {
        std::string did = apply_action(el.Get(), want, p.value("text", std::string()));
        if (did.empty())
            throw_rpc("unsupported",
                      "the matched control does not support the requested action; see 'actions'");
        r["action"] = did;
    }
    return r;
}

// Post WM_CHAR messages (optionally finishing with a posted Enter) into the NATIVE Win32 control
// located by the given conditions. Posted messages are delivered by the target's own UI thread
// and need no foreground/activation rights; genuine Win32 edit controls receive them verbatim.
// Office's managed/NetUI text sinks do not receive them - use ui_set_value (ValuePattern) there.
json op_post_chars(IUIAutomation* uia, const json& p, DWORD default_pid) {
    if (!p.contains("text") || !p["text"].is_string())
        throw_rpc("bad_params", "text is required");
    HWND h = nullptr;
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, &h);
    ComPtr<IUIAutomationElement> el = find_target(uia, root.Get(), p);
    if (!el) throw_rpc("not_found", "no control matched (name / control_type / automation_id) under that window");
    UIA_HWND target = nullptr;
    if (FAILED(el->get_CurrentNativeWindowHandle(&target)) || !target)
        throw_rpc("unsupported",
                  "the located control has no native window handle; posted characters cannot reach it");
    std::wstring chars = to_wide(p["text"].get<std::string>());
    for (wchar_t c : chars)
        PostMessageW((HWND)(uintptr_t)target, WM_CHAR, (WPARAM)c, 0);
    bool enter = p.value("enter", false);
    if (enter) {
        PostMessageW((HWND)(uintptr_t)target, WM_KEYDOWN, (WPARAM)VK_RETURN, 0);
        PostMessageW((HWND)(uintptr_t)target, WM_KEYUP, (WPARAM)VK_RETURN, 0);
    }
    return {{"posted", (int)chars.size()}, {"native_hwnd", hex((uintptr_t)target)}, {"enter", enter},
            {"element", describe(el.Get())}};
}

}  // namespace

// ---- worker thread + bounded dispatch ---------------------------------------------------

struct UiaService::Impl {
    std::thread worker;
    std::mutex mu;
    std::condition_variable cv;
    bool quit = false;

    struct Job {
        std::string method;
        json params;
        DWORD default_pid;
        // result
        std::mutex m;
        std::condition_variable done_cv;
        bool done = false;
        json result;
        RpcError error;
        bool failed = false;
    };
    std::shared_ptr<Job> pending;  // at most one queued/running

    ComPtr<IUIAutomation> uia;  // created lazily, lives on the worker thread
    bool com_ready = false;

    Impl() {
        worker = std::thread([this] { run(); });
    }
    ~Impl() {
        {
            std::lock_guard<std::mutex> g(mu);
            quit = true;
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    void run() {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        for (;;) {
            std::shared_ptr<Job> job;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [this] { return quit || pending != nullptr; });
                if (quit && !pending) break;
                job = pending;
                pending = nullptr;
            }
            if (job) execute(*job);
        }
        uia.Reset();
        CoUninitialize();
    }

    void execute(Job& job) {
        try {
            if (!com_ready) {
                HRESULT hr =
                    CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&uia));
                if (FAILED(hr) || !uia) throw_rpc("ui_error", "could not create the UI Automation engine", hr);
                com_ready = true;
            }
            json r;
            if (job.method == "ui_windows") r = op_windows(uia.Get(), job.params, job.default_pid);
            else if (job.method == "ui_tree") r = op_tree(uia.Get(), job.params, job.default_pid);
            else if (job.method == "ui_invoke") r = op_invoke(uia.Get(), job.params, job.default_pid);
            else if (job.method == "ui_set_value") r = op_set_value(uia.Get(), job.params, job.default_pid);
            else if (job.method == "ui_walk_find") r = op_walk_find(uia.Get(), job.params, job.default_pid);
            else if (job.method == "ui_post_chars") r = op_post_chars(uia.Get(), job.params, job.default_pid);
            else throw_rpc("unknown_method", "unknown UI method '" + job.method + "'");
            std::lock_guard<std::mutex> g(job.m);
            job.result = std::move(r);
            job.done = true;
        } catch (const RpcError& e) {
            std::lock_guard<std::mutex> g(job.m);
            job.error = e;
            job.failed = true;
            job.done = true;
        } catch (const std::exception& e) {
            std::lock_guard<std::mutex> g(job.m);
            job.error = RpcError{"ui_error", e.what()};
            job.failed = true;
            job.done = true;
        }
        job.done_cv.notify_all();
    }
};

UiaService::UiaService() : impl_(std::make_unique<Impl>()) {}
UiaService::~UiaService() = default;

json UiaService::call(const std::string& method, const json& params, unsigned long default_pid) {
    int timeout_ms = params.value("timeout_ms", 8000);
    if (timeout_ms < 500) timeout_ms = 500;

    auto job = std::make_shared<Impl::Job>();
    job->method = method;
    job->params = params;
    job->default_pid = (DWORD)default_pid;

    {
        std::unique_lock<std::mutex> lk(impl_->mu);
        if (impl_->pending)
            throw_rpc("ui_busy", "a previous UI Automation call is still in progress (it may be waiting on a "
                                 "frozen target UI); try again once the target is running");
        impl_->pending = job;
    }
    impl_->cv.notify_one();

    std::unique_lock<std::mutex> lk(job->m);
    if (!job->done_cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return job->done; })) {
        throw_rpc("ui_timeout", "the UI Automation call did not finish within " + std::to_string(timeout_ms) +
                                    "ms. The target's UI thread may be frozen (stopped at a breakpoint); let it "
                                    "run, then retry.");
    }
    if (job->failed) throw_rpc(job->error.code, job->error.message, job->error.hr);
    return job->result;
}
