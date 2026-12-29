// UI Automation service implementation. See uia.h for the model.

#include "uia.h"

#include <uiautomation.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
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
    ComPtr<IUIAutomationExpandCollapsePattern> ep;
    if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(&ep))) && ep) {
        ExpandCollapseState es = ExpandCollapseState_LeafNode;
        if (SUCCEEDED(ep->get_CurrentExpandCollapseState(&es)))
            j["expand_state"] = es == ExpandCollapseState_Expanded    ? "expanded"
                                : es == ExpandCollapseState_Collapsed ? "collapsed"
                                : es == ExpandCollapseState_LeafNode  ? "leaf"
                                                                      : "partial";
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
    if (ep) actions.push_back("expand_collapse");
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

// A tree walk's node allowance. Every visited element is charged, the root included, so `used`
// never exceeds `limit`. The flags say what kept part of the tree from being visited.
struct WalkBudget {
    int limit;
    int max_depth;
    int used = 0;
    bool truncated = false;      // stopped at the node limit
    bool depth_limited = false;  // some element at max_depth has children

    WalkBudget(const json& p, int default_depth, int default_nodes)
        : limit((std::max)(1, p.value("max_nodes", default_nodes))),
          max_depth((std::max)(0, p.value("max_depth", default_depth))) {}

    bool take() {
        if (used >= limit) {
            truncated = true;
            return false;
        }
        ++used;
        return true;
    }

    void report(json& r) const {
        r["nodes"] = used;
        if (truncated) r["truncated"] = true;
        if (depth_limited) r["depth_limited"] = true;
    }
};

// Describe `el` (already charged to the budget) and its descendants.
void walk(IUIAutomationTreeWalker* walker, IUIAutomationElement* el, int depth, WalkBudget& budget, json& node) {
    node = describe(el);
    ComPtr<IUIAutomationElement> child;
    if (FAILED(walker->GetFirstChildElement(el, &child)) || !child) return;
    if (depth >= budget.max_depth) {
        budget.depth_limited = true;
        node["children_omitted"] = true;
        return;
    }
    json children = json::array();
    while (child) {
        if (!budget.take()) {
            node["children_omitted"] = true;
            break;
        }
        json cn;
        walk(walker, child.Get(), depth + 1, budget, cn);
        children.push_back(std::move(cn));
        ComPtr<IUIAutomationElement> next;
        if (FAILED(walker->GetNextSiblingElement(child.Get(), &next))) break;
        child = next;
    }
    if (!children.empty()) node["children"] = children;
}

json op_tree(IUIAutomation* uia, const json& p, DWORD default_pid) {
    WalkBudget budget(p, 8, 2000);
    HWND h = nullptr;
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, &h);
    ComPtr<IUIAutomationTreeWalker> walker;
    HRESULT hr = p.value("raw", false) ? uia->get_RawViewWalker(&walker) : uia->get_ControlViewWalker(&walker);
    if (FAILED(hr) || !walker) throw_rpc("ui_error", "could not get a UIA tree walker", hr);
    json node;
    budget.take();
    walk(walker.Get(), root.Get(), 0, budget, node);
    json r = {{"hwnd", hex((uintptr_t)h)}, {"root", node}};
    budget.report(r);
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

// What an action did: the verb performed, or "" with the last failure (S_OK: no such pattern).
struct ActionResult {
    std::string did;
    HRESULT hr = S_OK;
};

// Apply one action verb to an element. `text` carries the value for set_value. "auto" performs
// the first of invoke, select, toggle, expand that works. Shared by ui_invoke and ui_walk_find
// (the latter reaches elements that condition-based find_target cannot see).
ActionResult apply_action(IUIAutomationElement* el, const std::string& want, const std::string& text) {
    ActionResult r;
    auto done = [&](HRESULT hr) {
        if (SUCCEEDED(hr)) r.did = want;
        else r.hr = hr;
    };
    if (want == "invoke") {
        ComPtr<IUIAutomationInvokePattern> ip;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(&ip))) && ip) done(ip->Invoke());
    } else if (want == "select") {
        ComPtr<IUIAutomationSelectionItemPattern> sp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_PPV_ARGS(&sp))) && sp)
            done(sp->Select());
    } else if (want == "toggle") {
        ComPtr<IUIAutomationTogglePattern> tp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_TogglePatternId, IID_PPV_ARGS(&tp))) && tp) done(tp->Toggle());
    } else if (want == "expand" || want == "collapse") {
        ComPtr<IUIAutomationExpandCollapsePattern> ep;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_PPV_ARGS(&ep))) && ep)
            done(want == "expand" ? ep->Expand() : ep->Collapse());
    } else if (want == "set_value") {
        ComPtr<IUIAutomationValuePattern> vp;
        if (SUCCEEDED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
            BOOL ro = FALSE;
            if (SUCCEEDED(vp->get_CurrentIsReadOnly(&ro)) && ro) return r;
            el->SetFocus();  // a courtesy to controls that expect it; SetValue decides the outcome
            BstrGuard b(to_wide(text));
            done(vp->SetValue(b.b));
        }
    } else if (want == "auto") {
        for (const char* v : {"invoke", "select", "toggle", "expand"}) {
            ActionResult one = apply_action(el, v, text);
            if (!one.did.empty()) return one;
            if (FAILED(one.hr)) r.hr = one.hr;
        }
    }
    return r;
}

// Read and check the action (and its text) before anything is searched for or touched.
std::string action_param(const json& p, const char* def, bool walker) {
    std::string want = lower(p.value("action", std::string(def)));
    static const std::set<std::string> common = {"auto", "invoke", "select", "toggle", "expand", "collapse", "set_value"};
    if (!common.count(want) && want != (walker ? "none" : "focus"))
        throw_rpc("bad_params", "unknown action '" + want + "'; use " + (walker ? "none" : "focus") +
                                    ", auto, invoke, select, toggle, expand, collapse or set_value");
    if (want == "set_value" && !(p.contains("text") && p["text"].is_string()))
        throw_rpc("bad_params", "action set_value needs text");
    return want;
}

std::string perform(IUIAutomationElement* el, const std::string& want, const json& p) {
    ActionResult r = apply_action(el, want, want == "set_value" ? p["text"].get<std::string>() : std::string());
    if (r.did.empty())
        throw_rpc("unsupported",
                  FAILED(r.hr) ? "the control did not perform the requested action"
                               : "the control does not support the requested action; see 'actions' from ui_tree",
                  r.hr);
    return r.did;
}

json op_invoke(IUIAutomation* uia, const json& p, DWORD default_pid) {
    std::string want = action_param(p, "auto", false);
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, nullptr);
    ComPtr<IUIAutomationElement> el = find_target(uia, root.Get(), p);
    if (!el) throw_rpc("not_found", "no control matched (name / control_type / automation_id) under that window");

    if (p.value("focus", false) || want == "focus") {
        // SetFocus also "succeeds" on a control that cannot have the focus, such as a label.
        BOOL can = TRUE, has = FALSE;
        if (SUCCEEDED(el->get_CurrentIsKeyboardFocusable(&can)) && !can)
            throw_rpc("unsupported", "the control cannot take the keyboard focus");
        HRESULT hr = el->SetFocus();
        if (FAILED(hr)) throw_rpc("ui_error", "the control did not take the focus", hr);
        if (want == "focus") {
            el->get_CurrentHasKeyboardFocus(&has);  // false when, say, its window stayed in the background
            return {{"action", "focus"}, {"focused", has != FALSE}, {"element", describe(el.Get())}};
        }
    }
    std::string did = perform(el.Get(), want, p);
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
    HRESULT focus = el->SetFocus();  // a courtesy to controls that expect it; SetValue decides the outcome
    BstrGuard b(to_wide(p["text"].get<std::string>()));
    HRESULT hr = vp->SetValue(b.b);
    if (FAILED(hr)) throw_rpc("ui_error", "ValuePattern.SetValue failed", hr);
    json r = {{"ok", true}, {"element", describe(el.Get())}};
    if (FAILED(focus)) r["focus_error"] = hr_text(focus);
    return r;
}

// ---- walk-located operations ------------------------------------------------------------
//
// Condition-based searches (find_target) evaluate properties through the UIA condition engine,
// which cannot reach some actionable elements; the raw view exposes more. ui_walk_find locates
// an element by walking the RAW view tree (budget- and depth-bounded like op_tree) and then acts
// on it through the same apply_action verbs as ui_invoke.

// `el` matches when its name OR its automation id equals the wanted one.
bool walk_matches(IUIAutomationElement* el, const std::string& name, const std::string& aid) {
    auto equals = [](HRESULT hr, BSTR b, const std::string& want) {
        if (FAILED(hr) || !b) return false;
        bool same = bstr_to_utf8(b) == want;
        SysFreeString(b);
        return same;
    };
    BSTR b = nullptr;
    if (!name.empty()) {
        HRESULT hr = el->get_CurrentName(&b);
        if (equals(hr, b, name)) return true;
    }
    b = nullptr;
    if (!aid.empty()) {
        HRESULT hr = el->get_CurrentAutomationId(&b);
        if (equals(hr, b, aid)) return true;
    }
    return false;
}

// Collect the matches among `el` (already charged to the budget) and its descendants. The inside
// of a match is not searched.
void walk_find(IUIAutomationTreeWalker* walker, IUIAutomationElement* el, int depth, WalkBudget& budget,
               const std::string& name, const std::string& aid, std::vector<ComPtr<IUIAutomationElement>>& hits) {
    if (walk_matches(el, name, aid)) {
        hits.push_back(el);
        return;
    }
    ComPtr<IUIAutomationElement> child;
    if (FAILED(walker->GetFirstChildElement(el, &child)) || !child) return;
    if (depth >= budget.max_depth) {
        budget.depth_limited = true;
        return;
    }
    while (child && budget.take()) {
        walk_find(walker, child.Get(), depth + 1, budget, name, aid, hits);
        ComPtr<IUIAutomationElement> next;
        if (FAILED(walker->GetNextSiblingElement(child.Get(), &next))) break;
        child = next;
    }
}

json op_walk_find(IUIAutomation* uia, const json& p, DWORD default_pid) {
    std::string name = p.value("name", std::string());
    std::string aid = p.value("automation_id", std::string());
    if (name.empty() && aid.empty())
        throw_rpc("bad_params", "ui_walk_find needs name and/or automation_id");
    std::string want = action_param(p, "none", true);
    int occurrence = p.value("occurrence", 0);
    WalkBudget budget(p, 14, 6000);
    ComPtr<IUIAutomationElement> root = resolve_root(uia, p, default_pid, nullptr);
    ComPtr<IUIAutomationTreeWalker> walker;
    if (FAILED(uia->get_RawViewWalker(&walker)) || !walker)
        throw_rpc("ui_error", "could not get the raw-view walker");
    std::vector<ComPtr<IUIAutomationElement>> hits;
    budget.take();
    walk_find(walker.Get(), root.Get(), 0, budget, name, aid, hits);
    json found = {{"hits", hits.size()}};
    budget.report(found);
    if (occurrence < 0 || occurrence >= (int)hits.size()) {
        std::string why = hits.empty() ? "no element matched (name / automation_id)"
                                       : "occurrence " + std::to_string(occurrence) + " is out of range; " +
                                             std::to_string(hits.size()) + " matched";
        if (budget.truncated) why += "; the walk stopped at max_nodes";
        if (budget.depth_limited) why += "; elements below max_depth were not searched";
        throw RpcError{"not_found", why, S_OK, found};
    }
    ComPtr<IUIAutomationElement> el = hits[occurrence];
    json r = found;
    r["matched"] = describe(el.Get());  // as found, before the action
    if (want != "none") r["action"] = perform(el.Get(), want, p);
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
    bool enter = p.value("enter", false);
    int posted = 0;
    auto post = [&](UINT msg, WPARAM wp, const char* what) {
        if (PostMessageW((HWND)target, msg, wp, 0)) return;
        HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
        throw RpcError{"ui_error",
                       std::string("posting ") + what + " failed after " + std::to_string(posted) + " of " +
                           std::to_string(chars.size()) + " characters; those already posted will still be delivered",
                       hr,
                       {{"posted", posted}, {"requested", chars.size()}}};
    };
    for (wchar_t c : chars) {
        post(WM_CHAR, (WPARAM)c, "text");
        ++posted;
    }
    if (enter) {
        post(WM_KEYDOWN, VK_RETURN, "Enter");
        post(WM_KEYUP, VK_RETURN, "Enter");
    }
    // Queued, not yet handled: read the control back to see what it made of the characters.
    return {{"posted", posted}, {"native_hwnd", hex((uintptr_t)target)}, {"enter", enter},
            {"element", describe(el.Get())}};
}

}  // namespace

// ---- worker thread + bounded dispatch ---------------------------------------------------
//
// One worker thread owns every UIA object and runs one job at a time, in arrival order. A timer
// thread answers a job whose time is up:
//   started     -> ui_timeout. The call cannot be cancelled and may still take effect; its late
//                  result is dropped.
//   not started -> ui_busy. The job is removed, so it never runs and can safely be sent again.
// Each job is answered exactly once, with the lock held, so stop() leaves no reply behind. The
// threads are detached and share the state: a worker blocked in a frozen process cannot be joined.

using Clock = std::chrono::steady_clock;

struct UiaService::State {
    struct Job {
        std::string method;
        json params;
        DWORD default_pid = 0;
        Reply reply;
        int timeout_ms = 0;
        Clock::time_point start_by;  // ui_busy if not started by then
        Clock::time_point finish_by;
        bool answered = false;

        void answer(const json* result, const RpcError* error) {
            if (answered) return;
            answered = true;
            reply(result, error);
        }
    };
    using JobPtr = std::shared_ptr<Job>;

    std::mutex mu;
    std::condition_variable work_cv, timer_cv;
    std::deque<JobPtr> queue;
    JobPtr running;
    bool threads_started = false;
    bool quit = false;

    static json execute(ComPtr<IUIAutomation>& uia, const Job& job) {
        if (!uia) {
            HRESULT hr = CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&uia));
            if (FAILED(hr) || !uia) throw_rpc("ui_error", "could not create the UI Automation engine", hr);
        }
        if (job.method == "ui_windows") return op_windows(uia.Get(), job.params, job.default_pid);
        if (job.method == "ui_tree") return op_tree(uia.Get(), job.params, job.default_pid);
        if (job.method == "ui_invoke") return op_invoke(uia.Get(), job.params, job.default_pid);
        if (job.method == "ui_set_value") return op_set_value(uia.Get(), job.params, job.default_pid);
        if (job.method == "ui_walk_find") return op_walk_find(uia.Get(), job.params, job.default_pid);
        if (job.method == "ui_post_chars") return op_post_chars(uia.Get(), job.params, job.default_pid);
        throw_rpc("unknown_method", "unknown UI method '" + job.method + "'");
    }

    void work() {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        {
            ComPtr<IUIAutomation> uia;
            std::unique_lock<std::mutex> lk(mu);
            for (;;) {
                work_cv.wait(lk, [this] { return quit || !queue.empty(); });
                if (quit) break;
                JobPtr job = queue.front();
                queue.pop_front();
                running = job;
                timer_cv.notify_all();
                lk.unlock();

                json result;
                std::optional<RpcError> error;
                try {
                    result = execute(uia, *job);
                } catch (const RpcError& e) {
                    error = e;
                } catch (const json::exception& e) {
                    error = RpcError{"bad_params", e.what()};
                } catch (const std::exception& e) {
                    error = RpcError{"ui_error", e.what()};
                }

                lk.lock();
                running = nullptr;
                job->answer(error ? nullptr : &result, error ? &*error : nullptr);
            }
        }
        CoUninitialize();
    }

    void watch() {
        std::unique_lock<std::mutex> lk(mu);
        while (!quit) {
            Clock::time_point now = Clock::now();
            Clock::time_point next = (Clock::time_point::max)();
            if (running && !running->answered) {
                if (now >= running->finish_by) {
                    RpcError e{"ui_timeout",
                               "the UI Automation call did not finish within " + std::to_string(running->timeout_ms) +
                                   "ms and may still take effect. The target's UI thread may be frozen (stopped at a "
                                   "breakpoint); let it run, then check before repeating an action."};
                    running->answer(nullptr, &e);
                } else {
                    next = running->finish_by;
                }
            }
            for (auto it = queue.begin(); it != queue.end();) {
                if (now >= (*it)->start_by) {
                    RpcError e{"ui_busy",
                               "a previous UI Automation call is still in progress (it may be waiting on a frozen "
                               "target UI), so this one was not started; try again once the target is running"};
                    (*it)->answer(nullptr, &e);
                    it = queue.erase(it);
                } else {
                    next = (std::min)(next, (*it)->start_by);
                    ++it;
                }
            }
            if (next == (Clock::time_point::max)()) timer_cv.wait(lk);
            else timer_cv.wait_until(lk, next);
        }
    }
};

UiaService::UiaService() : state_(std::make_shared<State>()) {}
UiaService::~UiaService() { stop(); }

void UiaService::submit(const std::string& method, const json& params, unsigned long default_pid, Reply reply) {
    auto job = std::make_shared<State::Job>();
    job->method = method;
    job->params = params;
    job->default_pid = (DWORD)default_pid;
    job->reply = std::move(reply);
    job->timeout_ms = (std::max)(500, params.value("timeout_ms", 8000));

    std::lock_guard<std::mutex> g(state_->mu);
    if (state_->quit) {
        RpcError e{"session_ended", "the debugging session is ending"};
        job->answer(nullptr, &e);
        return;
    }
    Clock::time_point now = Clock::now();
    job->finish_by = now + std::chrono::milliseconds(job->timeout_ms);
    // Behind a call that has already timed out there is little hope: wait only briefly, in case the
    // target has just been resumed (the blocked call then takes up to about half a second to end).
    bool stuck = state_->running && state_->running->answered;
    job->start_by = stuck ? (std::min)(job->finish_by, now + std::chrono::milliseconds(2000)) : job->finish_by;
    state_->queue.push_back(job);
    if (!state_->threads_started) {
        state_->threads_started = true;
        std::thread([s = state_] { s->work(); }).detach();
        std::thread([s = state_] { s->watch(); }).detach();
    }
    state_->work_cv.notify_all();
    state_->timer_cv.notify_all();
}

bool UiaService::stop() {
    std::lock_guard<std::mutex> g(state_->mu);
    if (!state_->quit) {
        state_->quit = true;
        if (state_->running) {
            RpcError e{"session_ended", "the debugging session ended before the UI Automation call finished; it may "
                                        "still take effect"};
            state_->running->answer(nullptr, &e);
        }
        RpcError e{"session_ended", "the debugging session ended before the UI Automation call was started"};
        for (auto& job : state_->queue) job->answer(nullptr, &e);
        state_->queue.clear();
        state_->work_cv.notify_all();
        state_->timer_cv.notify_all();
    }
    return !state_->running;
}
