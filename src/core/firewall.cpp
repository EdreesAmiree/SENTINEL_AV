#include "firewall.h"
#include <netfw.h>
#include <comdef.h>
#include <objbase.h>
#include <oleauto.h>

// Some SDK / MinGW copies of netfw.h do not expose NET_FW_IP_PROTOCOL_ANY, but
// MSVC's copy declares it as an *enumerator*, so a "#define" of that name would
// shadow an SDK identifier and put_Protocol() would then be handed a plain int
// ("C2664: cannot convert from 'int' to 'NET_FW_IP_PROTOCOL'"). An explicitly
// cast constant works with every SDK version.
namespace {
constexpr NET_FW_IP_PROTOCOL kProtocolAny = static_cast<NET_FW_IP_PROTOCOL>(256);
}

namespace sn {

static const wchar_t* kGroup = L"SENTINEL";
static const wchar_t* kAllowName = L"SENTINEL-LOCKDOWN-ALLOW-SELF";

struct BStr {
    BSTR b = nullptr;
    BStr() = default;
    explicit BStr(const wchar_t* s) { b = SysAllocString(s); }
    explicit BStr(const std::wstring& s) { b = SysAllocStringLen(s.c_str(), (UINT)s.size()); }
    ~BStr() { if (b) SysFreeString(b); }
    BStr(const BStr&) = delete;
    BStr& operator=(const BStr&) = delete;
    operator BSTR() const { return b; }
    BSTR* addr() { return &b; }
};

static std::wstring fromBstr(BSTR b) { return b ? std::wstring(b, SysStringLen(b)) : std::wstring(); }

struct ComInit {
    bool ok = false;
    ComInit() { ok = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)); }
    ~ComInit() { if (ok) CoUninitialize(); }
};

static HRESULT makePolicy(INetFwPolicy2** pp) {
    return CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                            (void**)pp);
}

std::wstring Firewall::statePath() { return joinPath(dataDir(), L"lockdown_state.txt"); }
bool Firewall::stateFileExists() { return fileExists(statePath()); }

// state file: simple key=value lines
static std::map<std::wstring, std::wstring> readState() {
    std::map<std::wstring, std::wstring> kv;
    std::string raw;
    if (!readFileText(Firewall::statePath(), raw, 1 << 20)) return kv;
    std::wstring t = fromUtf8(raw);
    size_t pos = 0;
    while (pos < t.size()) {
        size_t nl = t.find(L'\n', pos);
        std::wstring line = t.substr(pos, nl == std::wstring::npos ? std::wstring::npos : nl - pos);
        pos = (nl == std::wstring::npos) ? t.size() : nl + 1;
        line = trim(line);
        size_t eq = line.find(L'=');
        if (eq != std::wstring::npos) kv[trim(line.substr(0, eq))] = trim(line.substr(eq + 1));
    }
    return kv;
}

static bool writeState(const std::map<std::wstring, std::wstring>& kv) {
    std::wstring out;
    for (auto& [k, v] : kv) out += k + L"=" + v + L"\n";
    std::wstring tmp = Firewall::statePath() + L".tmp";
    if (!writeFileText(tmp, toUtf8(out))) return false;
    return MoveFileExW(tmp.c_str(), Firewall::statePath().c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

bool Firewall::isolatedActive() const { return readState().count(L"active") && readState()[L"active"] == L"1"; }

NET_FW_ACTION Firewall::profileAction(long profileBit, std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    NET_FW_ACTION action = NET_FW_ACTION_BLOCK;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable (requires elevated privileges)"; return NET_FW_ACTION_BLOCK; }
    NET_FW_PROFILE_TYPE2 p = (NET_FW_PROFILE_TYPE2)profileBit;
    if (FAILED(pol->get_DefaultOutboundAction(p, &action))) { pol->Release(); err = L"get_DefaultOutboundAction failed"; return NET_FW_ACTION_BLOCK; }
    pol->Release();
    return action;
}

bool Firewall::applyProfileAction(long profileBit, NET_FW_ACTION action, std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable"; return false; }
    HRESULT hr = pol->put_DefaultOutboundAction((NET_FW_PROFILE_TYPE2)profileBit, action);
    pol->Release();
    if (FAILED(hr)) { err = L"put_DefaultOutboundAction: " + hresultText(hr); return false; }
    return true;
}

bool Firewall::addAllowSelfRule(std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable"; return false; }

    INetFwRules* rules = nullptr;
    INetFwRule* rule = nullptr;
    bool ok = false;
    if (SUCCEEDED(pol->get_Rules(&rules)) && rules) {
        if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                                       __uuidof(INetFwRule), (void**)&rule)) && rule) {
            BStr name(kAllowName), desc(L"SENTINEL emergency containment: allow SENTINEL itself"),
                group(kGroup), app(exePath());
            rule->put_Name(name);
            rule->put_Description(desc);
            rule->put_Grouping(group);
            rule->put_ApplicationName(app);
            rule->put_Direction(NET_FW_RULE_DIR_OUT);
            rule->put_Action(NET_FW_ACTION_ALLOW);
            rule->put_Enabled(VARIANT_TRUE);
            rule->put_Profiles(NET_FW_PROFILE2_ALL);
            rule->put_Protocol(kProtocolAny);
            HRESULT hr = rules->Add(rule);
            ok = SUCCEEDED(hr);
            if (!ok) err = L"adding firewall rule failed: " + hresultText(hr);
        }
        rules->Release();
    }
    if (rule) rule->Release();
    pol->Release();
    return ok;
}

bool Firewall::isolate(std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) {
        err = L"Windows Firewall COM interface unavailable. Run SENTINEL as administrator.";
        return false;
    }

    struct P { long bit; const wchar_t* key; const wchar_t* fwKey; } profiles[] = {
        { NET_FW_PROFILE2_DOMAIN,  L"domain_out",  L"domain_fw"  },
        { NET_FW_PROFILE2_PRIVATE, L"private_out", L"private_fw" },
        { NET_FW_PROFILE2_PUBLIC,  L"public_out",  L"public_fw"  },
    };

    // 1. Record original state BEFORE changing anything (crash-safe recovery).
    std::map<std::wstring, std::wstring> st;
    st[L"active"] = L"1";
    st[L"time"] = wfmt(L"%lld", (long long)nowEpoch());
    bool readable = true;
    for (auto& p : profiles) {
        NET_FW_ACTION out = NET_FW_ACTION_BLOCK;
        VARIANT_BOOL fw = VARIANT_FALSE;
        if (FAILED(pol->get_DefaultOutboundAction((NET_FW_PROFILE_TYPE2)p.bit, &out))) readable = false;
        if (FAILED(pol->get_FirewallEnabled((NET_FW_PROFILE_TYPE2)p.bit, &fw))) readable = false;
        st[p.key] = wfmt(L"%d", (int)out);
        st[p.fwKey] = fw == VARIANT_TRUE ? L"1" : L"0";
    }
    if (!readable) {
        pol->Release();
        err = L"Could not read current firewall profile state; aborting isolation to stay recoverable.";
        return false;
    }
    if (!writeState(st)) {
        pol->Release();
        err = L"Cannot write lockdown state file; aborting to stay recoverable.";
        return false;
    }

    // 2. Ensure firewall is on, then block outbound by default on all profiles.
    bool allOk = true;
    for (auto& p : profiles) {
        VARIANT_BOOL fw = VARIANT_FALSE;
        pol->get_FirewallEnabled((NET_FW_PROFILE_TYPE2)p.bit, &fw);
        if (fw != VARIANT_TRUE) {
            HRESULT hr = pol->put_FirewallEnabled((NET_FW_PROFILE_TYPE2)p.bit, VARIANT_TRUE);
            if (FAILED(hr)) { allOk = false; err = L"could not enable firewall: " + hresultText(hr); }
        }
        HRESULT hr = pol->put_DefaultOutboundAction((NET_FW_PROFILE_TYPE2)p.bit, NET_FW_ACTION_BLOCK);
        if (FAILED(hr)) { allOk = false; err = L"could not block outbound: " + hresultText(hr); }
    }
    pol->Release();

    // 3. Allow SENTINEL through so the UI/recovery path keeps working.
    std::wstring e2;
    removeRule(kAllowName, e2);
    addAllowSelfRule(e2);
    return allOk;
}

bool Firewall::restore(std::wstring& err) {
    auto st = readState();
    if (st.empty()) { err = L"No lockdown state recorded."; return false; }

    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"Windows Firewall COM interface unavailable."; return false; }

    struct P { long bit; const wchar_t* key; const wchar_t* fwKey; } profiles[] = {
        { NET_FW_PROFILE2_DOMAIN,  L"domain_out",  L"domain_fw"  },
        { NET_FW_PROFILE2_PRIVATE, L"private_out", L"private_fw" },
        { NET_FW_PROFILE2_PUBLIC,  L"public_out",  L"public_fw"  },
    };

    bool ok = true;
    for (auto& p : profiles) {
        NET_FW_ACTION out = (NET_FW_ACTION)_wtoi(st[p.key].c_str());
        if ((int)out != NET_FW_ACTION_BLOCK && (int)out != NET_FW_ACTION_ALLOW) out = NET_FW_ACTION_ALLOW;
        HRESULT hr = pol->put_DefaultOutboundAction((NET_FW_PROFILE_TYPE2)p.bit, out);
        if (FAILED(hr)) { ok = false; err = L"restore outbound failed: " + hresultText(hr); }
        // restore firewall enablement only if we turned it on
        if (st[p.fwKey] == L"0") {
            pol->put_FirewallEnabled((NET_FW_PROFILE_TYPE2)p.bit, VARIANT_FALSE);
        }
    }
    pol->Release();

    std::wstring e2;
    removeGroupRules(e2);
    deleteFileQuiet(statePath());
    return ok;
}

bool Firewall::removeGroupRules(std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable"; return false; }

    INetFwRules* rules = nullptr;
    std::vector<std::wstring> doomed;
    if (SUCCEEDED(pol->get_Rules(&rules)) && rules) {
        IUnknown* unk = nullptr;
        if (SUCCEEDED(rules->get__NewEnum(&unk)) && unk) {
            IEnumVARIANT* en = nullptr;
            if (SUCCEEDED(unk->QueryInterface(IID_IEnumVARIANT, (void**)&en)) && en) {
                VARIANT var;
                VariantInit(&var);
                while (en->Next(1, &var, nullptr) == S_OK) {
                    if (var.vt == VT_DISPATCH && var.pdispVal) {
                        INetFwRule* rule = nullptr;
                        if (SUCCEEDED(var.pdispVal->QueryInterface(__uuidof(INetFwRule), (void**)&rule)) && rule) {
                            BStr grouping;
                            if (SUCCEEDED(rule->get_Grouping(grouping.addr())) && fromBstr(grouping.b) == kGroup) {
                                BStr rn;
                                if (SUCCEEDED(rule->get_Name(rn.addr()))) doomed.push_back(fromBstr(rn.b));
                            }
                            rule->Release();
                        }
                    }
                    VariantClear(&var);
                    VariantInit(&var);
                }
                en->Release();
            }
            unk->Release();
        }
        for (auto& n : doomed) {
            BStr bn(n);
            if (SUCCEEDED(rules->Remove(bn))) ++lastContainedRules;
        }
        rules->Release();
    }
    pol->Release();
    return true;
}

bool Firewall::removeRule(const std::wstring& ruleName, std::wstring& err) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable"; return false; }
    INetFwRules* rules = nullptr;
    bool ok = false;
    if (SUCCEEDED(pol->get_Rules(&rules)) && rules) {
        BStr bn(ruleName);
        ok = SUCCEEDED(rules->Remove(bn)) || true;   // absent rule is not an error
        rules->Release();
    }
    pol->Release();
    return ok;
}

bool Firewall::blockRemote(const std::wstring& remoteIp, std::wstring& err, std::wstring& ruleName) {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable (run as administrator)"; return false; }
    INetFwRules* rules = nullptr;
    INetFwRule* rule = nullptr;
    bool ok = false;
    ruleName = L"SENTINEL-BLOCK-IP-" + remoteIp;
    if (SUCCEEDED(pol->get_Rules(&rules)) && rules) {
        if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                                       __uuidof(INetFwRule), (void**)&rule)) && rule) {
            BStr name(ruleName), group(kGroup), desc(L"SENTINEL: outbound block for suspicious remote host"),
                addr(remoteIp);
            rule->put_Name(name);
            rule->put_Description(desc);
            rule->put_Grouping(group);
            rule->put_Direction(NET_FW_RULE_DIR_OUT);
            rule->put_Action(NET_FW_ACTION_BLOCK);
            rule->put_Enabled(VARIANT_TRUE);
            rule->put_Profiles(NET_FW_PROFILE2_ALL);
            rule->put_Protocol(kProtocolAny);
            rule->put_RemoteAddresses(addr);
            HRESULT hr = rules->Add(rule);
            if (FAILED(hr)) err = L"Add rule failed: " + hresultText(hr);
            else ok = true;
        }
        rules->Release();
    }
    if (rule) rule->Release();
    pol->Release();
    return ok;
}

bool Firewall::firewallEnabledAllProfiles(bool& enabled, std::wstring& err) const {
    ComInit ci;
    INetFwPolicy2* pol = nullptr;
    if (FAILED(makePolicy(&pol)) || !pol) { err = L"NetFwPolicy2 unavailable"; enabled = false; return false; }
    bool ok = true;
    VARIANT_BOOL d = VARIANT_FALSE, p = VARIANT_FALSE, u = VARIANT_FALSE;
    pol->get_FirewallEnabled(NET_FW_PROFILE2_DOMAIN, &d);
    pol->get_FirewallEnabled(NET_FW_PROFILE2_PRIVATE, &p);
    pol->get_FirewallEnabled(NET_FW_PROFILE2_PUBLIC, &u);
    enabled = (d == VARIANT_TRUE) || (p == VARIANT_TRUE) || (u == VARIANT_TRUE);
    pol->Release();
    return ok;
}

Firewall::~Firewall() = default;

} // namespace sn
