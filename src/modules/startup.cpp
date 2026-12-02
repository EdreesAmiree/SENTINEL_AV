#include "startup.h"
#include "../modules/process.h"
#include <shlobj.h>
#include <knownfolders.h>
// initguid.h makes DEFINE_GUID() macros in the following headers emit definitions
// (needed for the COM/known-folder GUIDs). It does NOT provide CLSID_TaskScheduler
// or IID_ITaskService: MSVC's taskschd.h declares those two as plain EXTERN_C
// objects whose definitions live in Taskschd.lib, which the CMake target links
// (see CMakeLists.txt, target_link_libraries ... taskschd).
#include <initguid.h>
#include <taskschd.h>
#include <comdef.h>
#include <objbase.h>
#include <winsvc.h>
#include <shellapi.h>
#include <algorithm>
#include <cwctype>

namespace sn {

static const wchar_t* kBackupRoot = L"Software\\SENTINEL\\StartupBackup";

// Resolve the executable path out of a command line (quoted or not, env vars expanded).
static std::wstring exeFromCommand(const std::wstring& cmd) {
    std::wstring c = trim(cmd);
    if (c.empty()) return L"";
    if (c[0] == L'"') {
        size_t e = c.find(L'"', 1);
        if (e != std::wstring::npos) return envExpand(c.substr(1, e - 1));
        return envExpand(c.substr(1));
    }
    // unquoted: take up to " /" or the first space ending in .exe
    size_t exePos = lower(c).find(L".exe");
    if (exePos != std::wstring::npos) return envExpand(c.substr(0, exePos + 4));
    size_t sp = c.find(L' ');
    return envExpand(c.substr(0, sp == std::wstring::npos ? c.size() : sp));
}

static int riskForEntry(const StartupEntry& e) {
    int risk = 0;
    std::wstring lc = lower(e.command);
    if (e.sig == SigState::Unsigned) risk += 20;
    if (e.sig == SigState::Invalid) risk += 40;
    if (pathLooksWritable(e.exePath)) risk += 30;
    if (icontains(lc, L"powershell") && (icontains(lc, L"-enc") || icontains(lc, L"-windowstyle hidden") ||
                                         icontains(lc, L"bypass")))
        risk += 45;
    if (icontains(lc, L"mshta") || icontains(lc, L"wscript") || icontains(lc, L"cscript")) risk += 20;
    if (icontains(lc, L"rundll32") && icontains(lc, L"javascript:")) risk += 50;
    if (icontains(lc, L"http://") || icontains(lc, L"https://")) risk += 15;
    if (icontains(lc, L"certutil") || icontains(lc, L"bitsadmin")) risk += 25;
    if (!e.exePath.empty() && !fileExists(e.exePath)) risk += 8;
    if (risk > 100) risk = 100;
    return risk;
}

void StartupInspector::addEntry(StartupEntry e) {
    e.risk = riskForEntry(e);
    if (e.risk >= 60) e.note = L"Review: high-risk launch characteristics";
    std::lock_guard<std::mutex> lk(mu_);
    entries_.push_back(std::move(e));
}

// ---------------------------------------------------------------------------
void StartupInspector::collectRunKeys() {
    struct Root { HKEY key; const wchar_t* name; } roots[] = {
        { HKEY_CURRENT_USER, L"HKCU" },
        { HKEY_LOCAL_MACHINE, L"HKLM" },
    };
    const wchar_t* subs[] = {
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    };

    for (auto& r : roots) {
        for (auto sub : subs) {
            HKEY h = nullptr;
            if (RegOpenKeyExW(r.key, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
            DWORD idx = 0;
            for (;;) {
                wchar_t name[512];
                DWORD nameLen = 512;
                BYTE data[4096];
                DWORD dataLen = sizeof(data);
                DWORD type = 0;
                LONG rc = RegEnumValueW(h, idx, name, &nameLen, nullptr, &type, data, &dataLen);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS) { ++idx; continue; }
                ++idx;
                if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
                StartupEntry e;
                e.type = std::wstring(L"Run (") + r.name + L")";
                e.name = name;
                e.command = std::wstring((wchar_t*)data, dataLen / sizeof(wchar_t));
                while (!e.command.empty() && e.command.back() == L'\0') e.command.pop_back();
                e.exePath = exeFromCommand(e.command);
                if (!e.exePath.empty()) {
                    SigInfo si = verifySignatureCached(e.exePath);
                    e.sig = si.state;
                    e.publisher = si.signer.empty() ? L"-" : si.signer;
                }
                e.enabled = true;
                e.id = std::wstring(L"run|") + r.name + L"|" + sub + L"|" + name;
                addEntry(std::move(e));
            }
            RegCloseKey(h);
        }
    }
}

void StartupInspector::collectFolders() {
    struct F { const KNOWNFOLDERID* id; const wchar_t* label; } folders[] = {
        { &FOLDERID_Startup, L"Startup Folder" },
        { &FOLDERID_CommonStartup, L"Common Startup" },
    };
    for (auto& f : folders) {
        wchar_t* p = nullptr;
        if (FAILED(SHGetKnownFolderPath(*f.id, 0, nullptr, &p)) || !p) { if (p) CoTaskMemFree(p); continue; }
        std::wstring dir(p);
        CoTaskMemFree(p);
        if (!dirExists(dir)) continue;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (fd.cFileName[0] == L'.') continue;
            StartupEntry e;
            e.type = f.label;
            e.name = fd.cFileName;
            e.command = joinPath(dir, fd.cFileName);
            e.exePath = e.command;
            if (iends(e.command, L".lnk")) {
                IShellLinkW* lnk = nullptr;
                if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
                                               (void**)&lnk)) && lnk) {
                    IPersistFile* pf = nullptr;
                    if (SUCCEEDED(lnk->QueryInterface(IID_IPersistFile, (void**)&pf)) && pf) {
                        if (SUCCEEDED(pf->Load(e.command.c_str(), STGM_READ))) {
                            wchar_t target[MAX_PATH * 2];
                            WIN32_FIND_DATAW wfd{};
                            if (SUCCEEDED(lnk->GetPath(target, MAX_PATH * 2, &wfd, 0)) && target[0]) {
                                e.exePath = target;
                                e.command = target;
                            }
                        }
                        pf->Release();
                    }
                    lnk->Release();
                }
            }
            SigInfo si = verifySignatureCached(e.exePath);
            e.sig = si.state;
            e.publisher = si.signer.empty() ? L"-" : si.signer;
            e.id = L"folder|" + e.command;
            addEntry(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

// ---------------------------------------------------------------------------
static void enumTaskFolder(ITaskFolder* folder, std::vector<StartupEntry>& out, int depth) {
    if (!folder || depth > 3) return;
    IRegisteredTaskCollection* coll = nullptr;
    if (FAILED(folder->GetTasks(TASK_ENUM_HIDDEN, &coll)) || !coll) return;
    LONG count = 0;
    coll->get_Count(&count);
    for (LONG i = 1; i <= count; ++i) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_I4;
        v.lVal = i;
        IRegisteredTask* task = nullptr;
        if (FAILED(coll->get_Item(v, &task)) || !task) continue;

        StartupEntry e;
        e.type = L"Scheduled Task";
        BSTR path = nullptr, name = nullptr;
        if (SUCCEEDED(task->get_Path(&path)) && path) e.id = std::wstring(L"task|") + path;
        if (SUCCEEDED(task->get_Name(&name)) && name) e.name = name;
        if (path) SysFreeString(path);
        if (name) SysFreeString(name);

        TASK_STATE state = TASK_STATE_UNKNOWN;
        task->get_State(&state);
        e.enabled = (state != TASK_STATE_DISABLED);

        ITaskDefinition* def = nullptr;
        if (SUCCEEDED(task->get_Definition(&def)) && def) {
            IActionCollection* actions = nullptr;
            if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                LONG ac = 0;
                actions->get_Count(&ac);
                std::wstring cmdline;
                for (LONG a = 1; a <= ac; ++a) {
                    IAction* act = nullptr;
                    if (FAILED(actions->get_Item(a, &act)) || !act) continue;
                    IExecAction* ea = nullptr;
                    if (SUCCEEDED(act->QueryInterface(__uuidof(IExecAction), (void**)&ea)) && ea) {
                        BSTR ep = nullptr, args = nullptr;
                        if (SUCCEEDED(ea->get_Path(&ep)) && ep) {
                            cmdline = ep;
                            e.exePath = ep;
                        }
                        if (SUCCEEDED(ea->get_Arguments(&args)) && args) {
                            cmdline += L" ";
                            cmdline += args;
                        }
                        if (ep) SysFreeString(ep);
                        if (args) SysFreeString(args);
                        ea->Release();
                    }
                    act->Release();
                    if (!cmdline.empty()) break;
                }
                e.command = cmdline;
                actions->Release();
            }
            def->Release();
        }
        if (!e.exePath.empty()) {
            SigInfo si = verifySignatureCached(e.exePath);
            e.sig = si.state;
            e.publisher = si.signer.empty() ? L"-" : si.signer;
        }
        out.push_back(std::move(e));
        task->Release();
    }
    coll->Release();

    // recurse into subfolders
    ITaskFolderCollection* subs = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &subs)) && subs) {
        LONG sc = 0;
        subs->get_Count(&sc);
        for (LONG i = 1; i <= sc; ++i) {
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_I4;
            v.lVal = i;
            ITaskFolder* sub = nullptr;
            if (SUCCEEDED(subs->get_Item(v, &sub)) && sub) {
                enumTaskFolder(sub, out, depth + 1);
                sub->Release();
            }
        }
        subs->Release();
    }
}

void StartupInspector::collectTasks() {
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService,
                                (void**)&svc)) ||
        !svc)
        return;
    VARIANT empty;
    VariantInit(&empty);
    if (FAILED(svc->Connect(empty, empty, empty, empty))) { svc->Release(); return; }

    ITaskFolder* root = nullptr;
    std::vector<StartupEntry> found;
    if (SUCCEEDED(svc->GetFolder(_bstr_t(L"\\"), &root)) && root) {
        enumTaskFolder(root, found, 0);
        root->Release();
    }
    svc->Release();
    for (auto& e : found) addEntry(std::move(e));
}

void StartupInspector::collectServices() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;
    DWORD needed = 0, count = 0, resume = 0;
    DWORD bytesNeeded = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &bytesNeeded,
                          &count, &resume, nullptr);
    if (bytesNeeded == 0) { CloseServiceHandle(scm); return; }

    std::vector<BYTE> buf(bytesNeeded + 4096);
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(),
                              (DWORD)buf.size(), &needed, &count, &resume, nullptr)) {
        auto* items = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
        for (DWORD i = 0; i < count; ++i) {
            StartupEntry e;
            e.type = L"Service";
            e.name = items[i].lpServiceName;
            e.command = items[i].lpDisplayName ? items[i].lpDisplayName : L"";
            e.id = std::wstring(L"svc|") + items[i].lpServiceName;
            e.enabled = true;
            // start type + binary path
            SC_HANDLE svc = OpenServiceW(scm, items[i].lpServiceName, SERVICE_QUERY_CONFIG);
            if (svc) {
                DWORD cfgSize = 0;
                QueryServiceConfigW(svc, nullptr, 0, &cfgSize);
                if (cfgSize) {
                    std::vector<BYTE> cfg(cfgSize);
                    if (QueryServiceConfigW(svc, (LPQUERY_SERVICE_CONFIGW)cfg.data(), cfgSize, &cfgSize)) {
                        auto* q = (LPQUERY_SERVICE_CONFIGW)cfg.data();
                        if (q->lpBinaryPathName) {
                            e.exePath = exeFromCommand(q->lpBinaryPathName);
                            e.command = q->lpBinaryPathName;
                        }
                        e.enabled = q->dwStartType != SERVICE_DISABLED;
                        if (q->dwStartType == SERVICE_AUTO_START)
                            e.type = L"Service (automatic)";
                    }
                }
                CloseServiceHandle(svc);
            }
            SigInfo si = verifySignatureCached(e.exePath);
            e.sig = si.state;
            e.publisher = si.signer.empty() ? L"-" : si.signer;
            addEntry(std::move(e));
        }
    }
    CloseServiceHandle(scm);
}

void StartupInspector::collect(bool includeTasksAndServices) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        entries_.clear();
    }
    collectRunKeys();
    collectFolders();
    if (includeTasksAndServices) {
        collectTasks();
        collectServices();
    }

    std::lock_guard<std::mutex> lk(mu_);
    std::sort(entries_.begin(), entries_.end(),
              [](const StartupEntry& a, const StartupEntry& b) { return a.risk > b.risk; });
}

std::vector<StartupEntry> StartupInspector::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_;
}

size_t StartupInspector::count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_.size();
}

// ---------------------------------------------------------------------------
static std::wstring sanitize(const std::wstring& s) {
    std::wstring out;
    for (wchar_t c : s) out += (iswalnum(c)) ? c : L'_';
    if (out.size() > 120) out = out.substr(0, 120);
    return out;
}

bool StartupInspector::disable(const std::wstring& id, std::wstring& err) {
    if (istarts(id, L"run|")) {
        auto parts = split(id, L'|');
        if (parts.size() < 4) { err = L"bad id"; return false; }
        HKEY root = parts[1] == L"HKCU" ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        const std::wstring& sub = parts[2];
        const std::wstring& name = parts[3];
        std::wstring cmd;
        if (!regReadString(root, sub, name, cmd)) { err = L"value not found"; return false; }
        std::wstring backup = std::wstring(kBackupRoot) + L"\\" + sanitize(id);
        if (!regWriteString(HKEY_CURRENT_USER, backup, L"cmd", cmd) ||
            !regWriteString(HKEY_CURRENT_USER, backup, L"id", id)) {
            err = L"could not create backup"; return false;
        }
        if (!regDeleteValue(root, sub, name)) { err = L"could not remove value (admin required?)"; return false; }
        return true;
    }
    if (istarts(id, L"folder|")) {
        std::wstring path = id.substr(7);
        std::wstring dest = joinPath(dataDir(), L"disabled_startup");
        makeDirs(dest);
        std::wstring target = joinPath(dest, sanitize(fileName(path)) + L"_" + wfmt(L"%lld", (long long)nowEpoch()));
        if (!MoveFileExW(path.c_str(), target.c_str(), 0)) { err = L"move failed: " + winErrorText(GetLastError()); return false; }
        writeFileText(joinPath(dataDir(), L"disabled_startup\\index.txt"),
                      toUtf8(target + L"\t" + path + L"\n"), true);
        return true;
    }
    if (istarts(id, L"task|")) {
        std::wstring taskPath = id.substr(5);
        std::wstring cmd = L"schtasks.exe /Change /TN \"" + taskPath + L"\" /DISABLE";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        std::wstring mutableCmd = cmd;
        if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                            &si, &pi)) {
            err = L"could not run schtasks: " + winErrorText(GetLastError());
            return false;
        }
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (code != 0) { err = wfmt(L"schtasks returned %lu (administrator rights needed?)", code); return false; }
        return true;
    }
    if (istarts(id, L"svc|")) {
        std::wstring name = id.substr(4);
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) { err = L"OpenSCManager failed: " + winErrorText(GetLastError()); return false; }
        SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_CHANGE_CONFIG);
        bool ok = false;
        if (svc) {
            ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, nullptr,
                                      nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != 0;
            if (!ok) err = L"ChangeServiceConfig failed: " + winErrorText(GetLastError());
            CloseServiceHandle(svc);
        } else {
            err = L"OpenService failed: " + winErrorText(GetLastError());
        }
        CloseServiceHandle(scm);
        return ok;
    }
    err = L"Unsupported entry type";
    return false;
}

bool StartupInspector::enable(const std::wstring& id, std::wstring& err) {
    if (istarts(id, L"run|")) {
        auto parts = split(id, L'|');
        if (parts.size() < 4) { err = L"bad id"; return false; }
        HKEY root = parts[1] == L"HKCU" ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        std::wstring backup = std::wstring(kBackupRoot) + L"\\" + sanitize(id);
        std::wstring cmd;
        if (!regReadString(HKEY_CURRENT_USER, backup, L"cmd", cmd)) { err = L"no backup found"; return false; }
        if (!regWriteString(root, parts[2], parts[3], cmd)) { err = L"write failed (admin required?)"; return false; }
        regDeleteKeyTree(HKEY_CURRENT_USER, backup);
        return true;
    }
    if (istarts(id, L"task|")) {
        std::wstring taskPath = id.substr(5);
        std::wstring cmd = L"schtasks.exe /Change /TN \"" + taskPath + L"\" /ENABLE";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si,
                            &pi)) {
            err = L"could not run schtasks";
            return false;
        }
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (code != 0) { err = wfmt(L"schtasks returned %lu", code); return false; }
        return true;
    }
    if (istarts(id, L"svc|")) {
        std::wstring name = id.substr(4);
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) { err = L"OpenSCManager failed"; return false; }
        SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_CHANGE_CONFIG);
        bool ok = false;
        if (svc) {
            ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, nullptr,
                                      nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != 0;
            if (!ok) err = L"ChangeServiceConfig failed: " + winErrorText(GetLastError());
            CloseServiceHandle(svc);
        } else err = L"OpenService failed";
        CloseServiceHandle(scm);
        return ok;
    }
    if (istarts(id, L"folder|")) {
        err = L"Re-enable this item manually: the startup file was moved to "
              L"%LOCALAPPDATA%\\SENTINEL\\disabled_startup";
        return false;
    }
    err = L"Unsupported entry type";
    return false;
}

} // namespace sn
