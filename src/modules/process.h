// SENTINEL - process enumeration, risk heuristics, and process control
#pragma once
#include "../app/model.h"
#include <map>
#include <set>
#include <mutex>
#include <utility>   // std::pair (topWriters)

namespace sn {

class ProcessMonitor {
public:
    // Collect a fresh snapshot. Cheap enough to call every few seconds.
    void collect(int sigBudget = 24);

    std::vector<ProcInfo> snapshot() const;
    size_t count() const;
    // Top-N processes by write bytes in the last sample (ransomware attribution).
    std::vector<std::pair<DWORD, uint64_t>> topWriters(size_t n) const;
    ProcInfo find(DWORD pid) const;

    static bool isProtected(DWORD pid, const std::wstring& name, const std::wstring& path = L"");
    static bool isCriticalName(const std::wstring& name);
    static bool suspendProcess(DWORD pid, std::wstring& err);
    static bool resumeProcess(DWORD pid, std::wstring& err);
    static bool terminateProcess(DWORD pid, std::wstring& err);
    static std::wstring processNameOf(DWORD pid);
    static std::wstring processPathOf(DWORD pid);
    // true when SENTINEL itself suspended this PID (manual, auto-contained or lockdown)
    static bool isSuspendedByUs(DWORD pid);
    static size_t suspendedCount();
    // True when the user released this PID recently: auto-containment must back off.
    static bool manuallyResumedRecently(DWORD pid, int seconds = 180);
    static std::map<DWORD, std::wstring> pidNameMap();

private:
    struct Sample { uint64_t k = 0, u = 0, ioWrite = 0, tick = 0; };

    mutable std::mutex mu_;
    std::vector<ProcInfo> procs_;
    std::map<DWORD, Sample> prev_;
    std::map<std::wstring, SigState> sigCachePath_;
    uint64_t lastTick_ = 0;
};

int assessProcessRisk(const ProcInfo& pi, std::vector<std::wstring>& reasons);

// true when a path lives in a user-writable / temporary location
bool pathLooksWritable(const std::wstring& path);

} // namespace sn
