// SENTINEL - configuration store (INI-style, atomic rewrite)
#pragma once
#include "util.h"
#include <map>

namespace sn {

class Config {
public:
    std::map<std::wstring, std::wstring> kv;
    std::vector<std::wstring> protectedDirs;

    bool load();
    bool save() const;

    std::wstring path() const;

    int  i(const std::wstring& key, int def) const;
    bool b(const std::wstring& key, bool def) const;
    std::wstring s(const std::wstring& key, const std::wstring& def) const;
    void set(const std::wstring& key, const std::wstring& val) { kv[key] = val; }
    void set(const std::wstring& key, int v) { kv[key] = wfmt(L"%d", v); }
    void set(const std::wstring& key, bool v) { kv[key] = v ? L"1" : L"0"; }

    // convenience accessors with defaults applied on first run
    int  procIntervalMs() const        { return i(L"proc_interval_ms", 3000); }
    int  netIntervalMs() const         { return i(L"net_interval_ms", 4000); }
    bool minimizeToTray() const        { return b(L"minimize_to_tray", true); }
    bool closeToTray() const           { return b(L"close_to_tray", true); }
    bool startWithWindows() const      { return b(L"start_with_windows", false); }
    bool notifications() const         { return b(L"notifications", true); }
    bool autoContain() const           { return b(L"auto_contain", true); }
    bool armedTerminate() const        { return b(L"armed_terminate", false); }
    int  lockdownAutoRecoverMin() const{ return i(L"lockdown_auto_recover_min", 30); }
    int  ransomWindowSec() const       { return i(L"ransom_window_sec", 10); }
    int  ransomWriteThreshold() const  { return i(L"ransom_write_threshold", 180); }
    int  ransomRenameThreshold() const { return i(L"ransom_rename_threshold", 70); }
    int  ransomDeleteThreshold() const { return i(L"ransom_delete_threshold", 60); }
    bool canaryEnabled() const         { return b(L"canary_enabled", true); }
    bool monitorNetwork() const        { return b(L"monitor_network", true); }
    int  riskAlertThreshold() const    { return i(L"risk_alert_threshold", 70); }

    void applyDefaults();
};

} // namespace sn
