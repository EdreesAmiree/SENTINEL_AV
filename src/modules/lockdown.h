// SENTINEL - emergency containment orchestrator
#pragma once
#include "../app/model.h"
#include "../core/config.h"
#include "../core/firewall.h"
#include "../core/log.h"
#include "process.h"
#include "network.h"
#include "ransomware.h"
#include <functional>
#include <utility>

namespace sn {

class Lockdown {
public:
    using NotifyFn = std::function<void(Sev, const std::wstring&, const std::wstring&)>;

    void init(Config* cfg, EventLog* log, ProcessMonitor* procs, NetworkMonitor* net, Firewall* fw,
              RansomEngine* ransom);
    void setNotifier(NotifyFn fn) { notify_ = std::move(fn); }

    // Network isolation + suspension of suspect processes (never critical ones).
    bool engage(bool armedTerminate, const std::vector<DWORD>& extraTargets, std::wstring& err);

    // Restore network, resume everything we suspended.
    bool recover(std::wstring& err);

    LockdownStatus status() const;
    void tick();                       // auto-recovery timer
    bool pendingRecovery() const;      // a lockdown survived a restart
    void adoptPendingState();

private:
    void writeEvidence(const std::wstring& reason, const std::vector<ProcInfo>& suspects);

    Config* cfg_ = nullptr;
    EventLog* log_ = nullptr;
    ProcessMonitor* procs_ = nullptr;
    NetworkMonitor* net_ = nullptr;
    Firewall* fw_ = nullptr;
    RansomEngine* ransom_ = nullptr;

    mutable std::mutex mu_;
    LockdownStatus st_;
    std::vector<std::pair<DWORD, std::wstring>> suspended_;  // pid, name
    bool autoRecovered_ = false;
    NotifyFn notify_;
};

} // namespace sn
