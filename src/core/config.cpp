#include "config.h"
#include <shlobj.h>
#include <knownfolders.h>

namespace sn {

std::wstring Config::path() const { return joinPath(dataDir(), L"config.ini"); }

bool Config::load() {
    std::string raw;
    if (!readFileText(path(), raw)) { applyDefaults(); return false; }
    std::wstring text = fromUtf8(raw);
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = text.substr(pos, (nl == std::wstring::npos) ? std::wstring::npos : nl - pos);
        pos = (nl == std::wstring::npos) ? text.size() + 1 : nl + 1;
        line = trim(line);
        if (line.empty() || line[0] == L'#' || line[0] == L';' || line[0] == L'[') continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = trim(line.substr(0, eq));
        std::wstring val = trim(line.substr(eq + 1));
        if (key == L"protected_dir") {
            if (!val.empty()) protectedDirs.push_back(val);
        } else {
            kv[key] = val;
        }
    }
    applyDefaults();
    return true;
}

void Config::applyDefaults() {
    auto ensure = [&](const wchar_t* k, const wchar_t* v) { if (!kv.count(k)) kv[k] = v; };
    ensure(L"proc_interval_ms", L"3000");
    ensure(L"net_interval_ms", L"4000");
    ensure(L"minimize_to_tray", L"1");
    ensure(L"close_to_tray", L"1");
    ensure(L"start_with_windows", L"0");
    ensure(L"notifications", L"1");
    ensure(L"auto_contain", L"1");
    ensure(L"armed_terminate", L"0");
    ensure(L"lockdown_auto_recover_min", L"30");
    ensure(L"ransom_window_sec", L"10");
    ensure(L"ransom_write_threshold", L"180");
    ensure(L"ransom_rename_threshold", L"70");
    ensure(L"ransom_delete_threshold", L"60");
    ensure(L"canary_enabled", L"1");
    ensure(L"monitor_network", L"1");
    ensure(L"risk_alert_threshold", L"70");

    // Seed sensible defaults exactly once: if the operator deliberately removes every
    // protected folder, that choice must survive a restart.
    bool seeded = kv.count(L"protect_init") > 0;
    kv[L"protect_init"] = L"1";
    if (protectedDirs.empty() && !seeded) {
        wchar_t* p = nullptr;
        const KNOWNFOLDERID* ids[] = { &FOLDERID_Documents, &FOLDERID_Desktop, &FOLDERID_Pictures };
        for (auto id : ids) {
            if (SUCCEEDED(SHGetKnownFolderPath(*id, 0, nullptr, &p)) && p) {
                std::wstring d(p);
                CoTaskMemFree(p);
                p = nullptr;
                if (!d.empty() && dirExists(d)) protectedDirs.push_back(d);
            } else if (p) { CoTaskMemFree(p); p = nullptr; }
        }
    }
}

bool Config::save() const {
    std::wstring out;
    out += L"# SENTINEL configuration\n";
    for (auto& [k, v] : kv) out += k + L"=" + v + L"\n";
    for (auto& d : protectedDirs) out += L"protected_dir=" + d + L"\n";
    std::wstring tmp = path() + L".tmp";
    if (!writeFileText(tmp, toUtf8(out))) return false;
    return MoveFileExW(tmp.c_str(), path().c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

int Config::i(const std::wstring& key, int def) const {
    auto it = kv.find(key);
    if (it == kv.end()) return def;
    return _wtoi(it->second.c_str());
}
bool Config::b(const std::wstring& key, bool def) const {
    auto it = kv.find(key);
    if (it == kv.end()) return def;
    return it->second == L"1" || iequals(it->second, L"true");
}
std::wstring Config::s(const std::wstring& key, const std::wstring& def) const {
    auto it = kv.find(key);
    return it == kv.end() ? def : it->second;
}

} // namespace sn
