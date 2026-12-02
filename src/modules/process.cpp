#include "process.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <unordered_set>
#include <algorithm>

namespace sn {

static std::wstring strToLowerCopy(std::wstring s) { return lower(s); }

std::wstring ProcInfo::reasonsText() const {
    if (reasons.empty()) return L"";
    return join(reasons, L"; ");
}

std::wstring ProcInfo::startText() const {
    if (!startTime) return L"-";
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(startTime & 0xFFFFFFFF);
    ft.dwHighDateTime = (DWORD)(startTime >> 32);
    FILETIME local;
    SYSTEMTIME st;
    if (!FileTimeToLocalFileTime(&ft, &local)) return L"-";
    if (!FileTimeToSystemTime(&local, &st)) return L"-";
    return wfmt(L"%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
}

// ---------------------------------------------------------------------------
static const wchar_t* kCritical[] = {
    L"system", L"system idle process", L"registry", L"memory compression", L"memcompression",
    L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe", L"services.exe", L"lsass.exe",
    L"svchost.exe", L"dwm.exe", L"explorer.exe", L"fontdrvhost.exe", L"sihost.exe", L"ctfmon.exe",
    L"spoolsv.exe", L"audiodg.exe", L"msmpeng.exe", L"nissrv.exe", L"securityhealthservice.exe",
    L"securityhealthsystray.exe", L"searchindexer.exe", L"taskhostw.exe", L"runtimebroker.exe",
    L"startmenuexperiencehost.exe", L"shellhost.exe", L"textinputhost.exe",
    L"wsappx.exe", L"dllhost.exe", L"wmiprvse.exe", L"werfault.exe", L"lsaiso.exe",
};

bool ProcessMonitor::isCriticalName(const std::wstring& name) {
    std::wstring n = lower(name);
    for (auto c : kCritical) if (n == c) return true;
    return false;
}

bool ProcessMonitor::isProtected(DWORD pid, const std::wstring& name, const std::wstring& path) {
    if (pid <= 4) return true;                        // Idle / System / SMSS
    if (pid == GetCurrentProcessId()) return true;    // never touch ourselves
    // Protect our own binary by *path*, never by filename: a malware sample calling
    // itself "SENTINEL.exe" must not inherit our self-protection.
    std::wstring p = path.empty() ? processPathOf(pid) : path;
    if (!p.empty() && iequals(p, exePath())) return true;
    if (isCriticalName(name)) return true;
    return false;
}

// ---------------------------------------------------------------------------
bool pathLooksWritable(const std::wstring& path) {
    if (path.empty()) return false;
    std::wstring p = lower(path);
    static const wchar_t* dirs[] = {
        L"\\appdata\\local\\temp\\", L"\\windows\\temp\\", L"\\temp\\", L"\\downloads\\",
        L"\\appdata\\roaming\\", L"\\$recycle.bin\\", L"\\users\\public\\", L"\\programdata\\",
        L"\\perflogs\\", L"\\intel\\", L"\\tmp\\",
    };
    for (auto d : dirs) if (p.find(d) != std::wstring::npos) return true;
    return false;
}

static bool isScriptHostOrLolbin(const std::wstring& name) {
    static std::unordered_set<std::wstring> s = {
        L"powershell.exe", L"pwsh.exe", L"cmd.exe", L"wscript.exe", L"cscript.exe", L"mshta.exe",
        L"rundll32.exe", L"regsvr32.exe", L"certutil.exe", L"bitsadmin.exe", L"installutil.exe",
        L"msbuild.exe", L"wmic.exe", L"curl.exe", L"expand.exe", L"forfiles.exe",
    };
    return s.count(lower(name)) > 0;
}

static bool isOfficeOrBrowser(const std::wstring& name) {
    static std::unordered_set<std::wstring> s = {
        L"winword.exe", L"excel.exe", L"powerpnt.exe", L"outlook.exe", L"acrord32.exe",
        L"acrobat.exe", L"chrome.exe", L"msedge.exe", L"firefox.exe", L"brave.exe", L"opera.exe",
        L"thunderbird.exe", L"onenote.exe", L"mspub.exe", L"visio.exe",
    };
    return s.count(lower(name)) > 0;
}

int assessProcessRisk(const ProcInfo& pi, std::vector<std::wstring>& reasons) {
    int risk = 0;
    auto add = [&](int pts, const std::wstring& why) { risk += pts; reasons.push_back(why); };

    bool tempPath = pathLooksWritable(pi.path);
    if (tempPath) add(25, L"runs from a temporary/user-writable directory");

    if (pi.sig == SigState::Unsigned) add(12, L"unsigned binary");
    else if (pi.sig == SigState::Invalid) add(30, L"invalid digital signature (tampered?)");
    else if (pi.sig == SigState::Untrusted) add(10, L"signature chain not trusted");

    if (pi.sig == SigState::Unsigned && tempPath) add(20, L"unsigned program in temporary location");

    if (pi.path.empty() && pi.pid > 4) add(6, L"executable path not readable (possibly protected)");

    // unexpected parent -> child relationships (script host spawned by a document/browser)
    {
        std::wstring parent = ProcessMonitor::processNameOf(pi.ppid);
        if (isOfficeOrBrowser(parent) && isScriptHostOrLolbin(pi.name))
            add(30, L"spawned by " + parent + L" (unexpected script host)");
    }

    if (pi.name.empty()) add(2, L"unnamed process");

    if (risk > 100) risk = 100;
    if (risk < 0) risk = 0;
    return risk;
}

// ---------------------------------------------------------------------------
static std::wstring queryPath(HANDLE h, DWORD pid) {
    wchar_t buf[MAX_PATH * 2];
    DWORD sz = (DWORD)(sizeof(buf) / sizeof(wchar_t));
    if (QueryFullProcessImageNameW(h, 0, buf, &sz) && sz) return std::wstring(buf, sz);
    return L"";
}

std::wstring ProcessMonitor::processPathOf(DWORD pid) {
    if (pid == 0) return L"";
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    std::wstring p = queryPath(h, pid);
    CloseHandle(h);
    return p;
}

std::wstring ProcessMonitor::processNameOf(DWORD pid) {
    if (pid == 0) return L"";
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    std::wstring p = queryPath(h, pid);
    CloseHandle(h);
    return p.empty() ? L"" : fileName(p);
}

std::map<DWORD, std::wstring> ProcessMonitor::pidNameMap() {
    std::map<DWORD, std::wstring> m;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return m;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do { m[pe.th32ProcessID] = pe.szExeFile; } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return m;
}

void ProcessMonitor::collect(int sigBudget) {
    uint64_t nowTick = GetTickCount64();
    std::vector<ProcInfo> out;
    std::map<DWORD, Sample> next;
    std::map<std::wstring, SigState> newSigCache;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        int budget = sigBudget;
        out.reserve(256);

        if (Process32FirstW(snap, &pe)) {
            do {
                ProcInfo pi;
                pi.pid = pe.th32ProcessID;
                pi.ppid = pe.th32ParentProcessID;
                pi.name = pe.szExeFile;
                if (pi.pid == 0) continue;

                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pi.pid);
                DWORD openedMode = 1;
                if (!h) {
                    h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.pid);
                    openedMode = 2;
                }
                if (!h) {
                    pi.accessLimited = true;
                } else {
                    pi.path = queryPath(h, pi.pid);
                    if (!pi.path.empty()) pi.name = fileName(pi.path);

                    FILETIME c{}, e{}, k{}, u{};
                    if (GetProcessTimes(h, &c, &e, &k, &u)) {
                        pi.startTime = ((uint64_t)c.dwHighDateTime << 32) | c.dwLowDateTime;
                        Sample s;
                        s.k = ((uint64_t)k.dwHighDateTime << 32) | k.dwLowDateTime;
                        s.u = ((uint64_t)u.dwHighDateTime << 32) | u.dwLowDateTime;
                        s.tick = nowTick;
                        IO_COUNTERS io{};
                        if (GetProcessIoCounters(h, &io)) {
                            s.ioWrite = io.WriteTransferCount;
                            pi.writeBytes = io.WriteTransferCount;
                        }
                        auto it = prev_.find(pi.pid);
                        if (it != prev_.end() && nowTick > it->second.tick) {
                            uint64_t dcpu = (s.k + s.u) - (it->second.k + it->second.u);
                            uint64_t dt = nowTick - it->second.tick;
                            SYSTEM_INFO si{};
                            GetSystemInfo(&si);
                            double cores = si.dwNumberOfProcessors ? (double)si.dwNumberOfProcessors : 1.0;
                            pi.cpu = (double)dcpu / ((double)dt * 10000.0) / cores * 100.0;
                            if (pi.cpu < 0) pi.cpu = 0;
                            if (pi.cpu > 100.0) pi.cpu = 100.0;
                            if (s.ioWrite > it->second.ioWrite) pi.writeBytes = s.ioWrite - it->second.ioWrite;
                            else pi.writeBytes = 0;
                        } else {
                            pi.writeBytes = 0;
                        }
                        next[pi.pid] = s;
                    }

                    PROCESS_MEMORY_COUNTERS_EX pmc{};
                    pmc.cb = sizeof(pmc);
                    if (GetProcessMemoryInfo(h, (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc)))
                        pi.rss = (uint64_t)pmc.WorkingSetSize;
                    CloseHandle(h);
                }
                (void)openedMode;

                // signature: only pay the cost once per distinct binary
                if (!pi.path.empty()) {
                    auto cached = sigCachePath_.find(pi.path);
                    if (cached != sigCachePath_.end()) {
                        pi.sig = cached->second;
                    } else if (newSigCache.count(pi.path)) {
                        pi.sig = newSigCache[pi.path];
                    } else if (budget > 0) {
                        SigInfo si = verifySignatureCached(pi.path);
                        pi.sig = si.state;
                        pi.signer = si.signer;
                        newSigCache[pi.path] = si.state;
                        --budget;
                    } else {
                        pi.sig = SigState::Unknown;
                    }
                    // signer name is cheap once cached
                    if (pi.signer.empty() && pi.sig != SigState::Unknown && pi.sig != SigState::Unsigned) {
                        SigInfo si = verifySignatureCached(pi.path);
                        pi.signer = si.signer;
                    } else if (pi.signer.empty() && pi.sig == SigState::Unsigned) {
                        pi.signer = L"(none)";
                    }
                }

                pi.suspended = isSuspendedByUs(pi.pid);
                pi.risk = assessProcessRisk(pi, pi.reasons);
                out.push_back(std::move(pi));
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    // merge signature cache (monotonic, bounded)
    for (auto& [p, s] : newSigCache) sigCachePath_[p] = s;
    if (sigCachePath_.size() > 8192) sigCachePath_.clear();

    std::lock_guard<std::mutex> lk(mu_);
    procs_ = std::move(out);
    prev_ = std::move(next);
    lastTick_ = nowTick;
}

std::vector<ProcInfo> ProcessMonitor::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return procs_;
}

size_t ProcessMonitor::count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return procs_.size();
}

ProcInfo ProcessMonitor::find(DWORD pid) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& p : procs_) if (p.pid == pid) return p;
    return ProcInfo{};
}

std::vector<std::pair<DWORD, uint64_t>> ProcessMonitor::topWriters(size_t n) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::pair<DWORD, uint64_t>> v;
    for (auto& p : procs_) if (p.writeBytes > 0) v.emplace_back(p.pid, p.writeBytes);
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second > b.second; });
    if (v.size() > n) v.resize(n);
    return v;
}

// ---------------------------------------------------------------------------
// Every suspension path (operator, auto-containment, lockdown) goes through these
// helpers, so this is the single source of truth for "who did SENTINEL freeze?".
static std::set<DWORD> g_suspendedPids;
// PIDs that the user explicitly released; the ransomware engine must not re-contain
// them immediately or the Resume button becomes useless (suspend/resume ping-pong).
static std::map<DWORD, ULONGLONG> g_manualResumeTick;
static std::mutex g_suspendedMu;

bool ProcessMonitor::isSuspendedByUs(DWORD pid) {
    std::lock_guard<std::mutex> lk(g_suspendedMu);
    return g_suspendedPids.count(pid) > 0;
}

size_t ProcessMonitor::suspendedCount() {
    std::lock_guard<std::mutex> lk(g_suspendedMu);
    return g_suspendedPids.size();
}

typedef LONG (NTAPI* NtProcessFn)(HANDLE);

static NtProcessFn ntProcFn(const char* name) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) nt = LoadLibraryW(L"ntdll.dll");
    if (!nt) return nullptr;
    return (NtProcessFn)GetProcAddress(nt, name);
}

bool ProcessMonitor::suspendProcess(DWORD pid, std::wstring& err) {
    std::wstring p = processPathOf(pid);
    if (isProtected(pid, p.empty() ? L"" : fileName(p), p)) { err = L"Refused: protected system process"; return false; }
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) { err = L"OpenProcess failed: " + winErrorText(GetLastError()); return false; }
    NtProcessFn fn = ntProcFn("NtSuspendProcess");
    bool ok = fn && fn(h) == 0;
    if (!ok) err = fn ? L"NtSuspendProcess failed" : L"NtSuspendProcess unavailable";
    CloseHandle(h);
    if (ok) {
        std::lock_guard<std::mutex> lk(g_suspendedMu);
        g_suspendedPids.insert(pid);
    }
    return ok;
}

bool ProcessMonitor::resumeProcess(DWORD pid, std::wstring& err) {
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) { err = L"OpenProcess failed: " + winErrorText(GetLastError()); return false; }
    NtProcessFn fn = ntProcFn("NtResumeProcess");
    bool ok = fn && fn(h) == 0;
    if (!ok) err = fn ? L"NtResumeProcess failed" : L"NtResumeProcess unavailable";
    CloseHandle(h);
    if (ok) {
        std::lock_guard<std::mutex> lk(g_suspendedMu);
        bool wasOurs = g_suspendedPids.erase(pid) > 0;
        if (wasOurs) g_manualResumeTick[pid] = GetTickCount64();
    }
    return ok;
}

bool ProcessMonitor::manuallyResumedRecently(DWORD pid, int seconds) {
    std::lock_guard<std::mutex> lk(g_suspendedMu);
    auto it = g_manualResumeTick.find(pid);
    if (it == g_manualResumeTick.end()) return false;
    ULONGLONG age = (GetTickCount64() - it->second) / 1000;
    if (age > (ULONGLONG)seconds) { g_manualResumeTick.erase(it); return false; }
    return true;
}

bool ProcessMonitor::terminateProcess(DWORD pid, std::wstring& err) {
    std::wstring p = processPathOf(pid);
    if (isProtected(pid, p.empty() ? L"" : fileName(p), p)) { err = L"Refused: protected system process"; return false; }
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h) { err = L"OpenProcess failed: " + winErrorText(GetLastError()) + L" (try running elevated)"; return false; }
    bool ok = TerminateProcess(h, 1) != 0;
    if (!ok) err = L"TerminateProcess failed: " + winErrorText(GetLastError());
    CloseHandle(h);
    if (ok) {
        std::lock_guard<std::mutex> lk(g_suspendedMu);
        g_suspendedPids.erase(pid);
        g_manualResumeTick.erase(pid);
    }
    return ok;
}

} // namespace sn
