#include "lockdown.h"
#include <algorithm>

namespace sn {

void Lockdown::init(Config* cfg, EventLog* log, ProcessMonitor* procs, NetworkMonitor* net, Firewall* fw,
                    RansomEngine* ransom) {
    cfg_ = cfg;
    log_ = log;
    procs_ = procs;
    net_ = net;
    fw_ = fw;
    ransom_ = ransom;
}

void Lockdown::writeEvidence(const std::wstring& reason, const std::vector<ProcInfo>& suspects) {
    std::wstring dir = joinPath(dataDir(), L"forensics");
    makeDirs(dir);
    std::wstring stamp = stampNow();
    for (auto& c : stamp) if (c == L' ' || c == L':') c = L'_';
    std::wstring path = joinPath(dir, L"lockdown_" + stamp + L".json");

    std::wstring j = L"{\n";
    j += L"  \"event\": \"emergency_lockdown\",\n";
    j += L"  \"time\": \"" + jsonEscape(stampNow()) + L"\",\n";
    j += L"  \"host\": \"" + jsonEscape(computerName()) + L"\",\n";
    j += L"  \"elevated\": " + std::wstring(isElevated() ? L"true" : L"false") + L",\n";
    j += L"  \"reason\": \"" + jsonEscape(reason) + L"\",\n";

    j += L"  \"suspect_processes\": [\n";
    for (size_t i = 0; i < suspects.size(); ++i) {
        auto& p = suspects[i];
        j += L"    {\"pid\": " + wfmt(L"%lu", p.pid) + L", \"ppid\": " + wfmt(L"%lu", p.ppid) +
             L", \"name\": \"" + jsonEscape(p.name) + L"\", \"path\": \"" + jsonEscape(p.path) +
             L"\", \"risk\": " + wfmt(L"%d", p.risk) + L", \"signature\": \"" + sigStateText(p.sig) +
             L"\", \"reasons\": \"" + jsonEscape(p.reasonsText()) + L"\", \"start\": \"" +
             jsonEscape(p.startText()) + L"\"}";
        if (i + 1 < suspects.size()) j += L",";
        j += L"\n";
    }
    j += L"  ],\n";

    j += L"  \"network_connections\": [\n";
    auto conns = net_ ? net_->snapshot() : std::vector<NetConn>{};
    size_t emitted = 0;
    for (auto& c : conns) {
        if (c.state != L"ESTABLISHED" && c.state != L"LISTEN") continue;
        if (emitted >= 400) break;
        j += L"    {\"proto\": \"" + c.proto + L"\", \"local\": \"" + jsonEscape(c.local) + L"\", \"remote\": \"" +
             jsonEscape(c.remote) + L"\", \"state\": \"" + c.state + L"\", \"pid\": " + wfmt(L"%lu", c.pid) +
             L", \"process\": \"" + jsonEscape(c.proc) + L"\", \"risk\": " + wfmt(L"%d", c.risk) + L"}";
        if (++emitted < conns.size()) j += L",";
        j += L"\n";
    }
    j += L"  ],\n";

    if (ransom_) {
        auto rs = ransom_->status();
        j += L"  \"ransomware_engine\": {\"dirs\": " + wfmt(L"%d", rs.protectedDirs) + L", \"events_window\": " +
             wfmt(L"%d", rs.eventsInWindow) + L", \"writes\": " + wfmt(L"%d", rs.writes) + L", \"renames\": " +
             wfmt(L"%d", rs.renames) + L", \"deletes\": " + wfmt(L"%d", rs.deletes) + L", \"last_alert\": \"" +
             jsonEscape(rs.lastAlertText) + L"\"},\n";
    }
    j += L"  \"note\": \"Evidence captured by SENTINEL. Snapshot only - no user files were modified.\"\n}\n";
    writeFileText(path, toUtf8(j));

    std::lock_guard<std::mutex> lk(mu_);
    st_.evidencePath = path;
}

bool Lockdown::engage(bool armedTerminate, const std::vector<DWORD>& extraTargets, std::wstring& err) {
    if (!cfg_ || !log_) { err = L"not initialized"; return false; }

    // ---- 1. pick suspects (never protected/critical processes) -----------------
    int thr = cfg_->riskAlertThreshold();
    auto all = procs_ ? procs_->snapshot() : std::vector<ProcInfo>{};
    std::vector<ProcInfo> suspects;
    for (auto& p : all) {
        bool isExtra = std::find(extraTargets.begin(), extraTargets.end(), p.pid) != extraTargets.end();
        if (ProcessMonitor::isProtected(p.pid, p.name)) continue;
        if (!isExtra && p.risk < thr) continue;
        suspects.push_back(p);
        if (suspects.size() >= 64) break;   // bounded emergency action
    }

    log_->add(Sev::Critical, L"lockdown", L"Emergency lockdown initiated",
              wfmt(L"%d suspect process(es) selected; armed termination = %s", (int)suspects.size(),
                   armedTerminate ? L"YES" : L"no"));

    // ---- 2. network isolation -------------------------------------------------
    std::wstring ferr;
    bool netOk = fw_ && fw_->isolate(ferr);
    if (netOk) {
        log_->add(Sev::Alert, L"lockdown", L"Network isolation enabled",
                  L"Windows Firewall default outbound action set to BLOCK on all profiles; SENTINEL allowed.");
    } else {
        log_->add(Sev::Warn, L"lockdown", L"Network isolation FAILED", ferr);
        if (err.empty()) err = ferr;
    }

    // ---- 3. contain suspects --------------------------------------------------
    int suspCount = 0, termCount = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        suspended_.clear();
    }
    for (auto& p : suspects) {
        std::wstring e2;
        if (armedTerminate && p.risk >= 85) {
            if (ProcessMonitor::terminateProcess(p.pid, e2)) {
                ++termCount;
                log_->add(Sev::Critical, L"lockdown", L"Terminated process",
                          wfmt(L"%s (PID %lu) risk %d: %s", p.name.c_str(), p.pid, p.risk, p.reasonsText().c_str()));
            } else {
                log_->add(Sev::Warn, L"lockdown", L"Termination failed",
                          wfmt(L"%s (PID %lu): %s", p.name.c_str(), p.pid, e2.c_str()));
            }
        } else {
            if (ProcessMonitor::suspendProcess(p.pid, e2)) {
                ++suspCount;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    suspended_.emplace_back(p.pid, p.name);
                }
                log_->add(Sev::Alert, L"lockdown", L"Suspended process",
                          wfmt(L"%s (PID %lu) risk %d: %s", p.name.c_str(), p.pid, p.risk, p.reasonsText().c_str()));
            } else {
                log_->add(Sev::Warn, L"lockdown", L"Suspension failed",
                          wfmt(L"%s (PID %lu): %s", p.name.c_str(), p.pid, e2.c_str()));
            }
        }
    }

    // ---- 4. evidence ----------------------------------------------------------
    writeEvidence(netOk ? L"emergency lockdown" : L"emergency lockdown (network isolation failed)", suspects);

    // ---- 5. state -------------------------------------------------------------
    time_t now = nowEpoch();
    int mins = cfg_->lockdownAutoRecoverMin();
    {
        std::lock_guard<std::mutex> lk(mu_);
        st_.networkIsolated = netOk;
        st_.startedAt = now;
        st_.autoRecoverAt = mins > 0 ? now + (time_t)mins * 60 : 0;
        st_.containedProcesses = suspCount;
        st_.terminatedProcesses = termCount;
        st_.pendingRecovery = false;
        st_.lastAction = wfmt(L"Lockdown: %d suspended, %d terminated, network isolation %s", suspCount,
                              termCount, netOk ? L"ON" : L"FAILED");
    }

    auto rs = ransom_ ? ransom_->status() : RansomStatus{};
    (void)rs;
    if (notify_) {
        notify_(Sev::Critical, L"SENTINEL lockdown active",
                wfmt(L"%d process(es) suspended. Network isolation %s. Auto-recovery in %d min.",
                     suspCount, netOk ? L"enabled" : L"FAILED", mins));
    }
    return netOk || suspCount > 0;
}

bool Lockdown::recover(std::wstring& err) {
    bool ok = true;

    std::vector<std::pair<DWORD, std::wstring>> toResume;
    {
        std::lock_guard<std::mutex> lk(mu_);
        toResume = suspended_;
        suspended_.clear();
    }
    int resumed = 0;
    for (auto& [pid, name] : toResume) {
        std::wstring e2;
        if (ProcessMonitor::resumeProcess(pid, e2)) ++resumed;
        else if (log_) log_->add(Sev::Warn, L"lockdown", L"Resume failed",
                                 wfmt(L"%s (PID %lu): %s", name.c_str(), pid, e2.c_str()));
    }

    std::wstring ferr;
    bool netOk = fw_ && fw_->restore(ferr);
    if (!netOk) {
        ok = false;
        err = ferr;
        if (log_) log_->add(Sev::Warn, L"lockdown", L"Network restore failed", ferr);
    }

    if (log_) {
        log_->add(Sev::Alert, L"lockdown", L"Lockdown recovered",
                  wfmt(L"%d process(es) resumed, firewall profiles restored", resumed));
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        st_.networkIsolated = false;
        st_.pendingRecovery = false;
        st_.containedProcesses = 0;
        st_.autoRecoverAt = 0;
        st_.startedAt = 0;
        st_.lastAction = wfmt(L"Recovered: %d resumed, network %s", resumed, netOk ? L"restored" : L"NOT restored");
    }
    if (notify_) notify_(Sev::Info, L"SENTINEL lockdown released", L"Network settings restored and processes resumed.");
    return ok;
}

LockdownStatus Lockdown::status() const {
    std::lock_guard<std::mutex> lk(mu_);
    return st_;
}

bool Lockdown::pendingRecovery() const {
    std::lock_guard<std::mutex> lk(mu_);
    return st_.pendingRecovery;
}

void Lockdown::adoptPendingState() {
    if (!Firewall::stateFileExists()) return;
    std::wstring content;
    std::string raw;
    readFileText(Firewall::statePath(), raw, 1 << 20);
    content = fromUtf8(raw);
    time_t when = 0;
    size_t p = content.find(L"time=");
    if (p != std::wstring::npos) when = (time_t)_wtoi64(content.c_str() + p + 5);

    int mins = cfg_ ? cfg_->lockdownAutoRecoverMin() : 30;
    {
        std::lock_guard<std::mutex> lk(mu_);
        st_.networkIsolated = true;
        st_.pendingRecovery = true;
        st_.startedAt = when;
        st_.autoRecoverAt = mins > 0 ? when + (time_t)mins * 60 : 0;
        st_.lastAction = L"A previous lockdown was still active when SENTINEL started.";
        st_.containedPids.clear();
    }
    if (log_) {
        log_->add(Sev::Warn, L"lockdown", L"Recovered lockdown state from disk",
                  L"Network isolation was active at last shutdown. Use Recover to restore firewall settings.");
    }
    if (notify_) notify_(Sev::Warn, L"Lockdown still active",
                         L"SENTINEL found an active network isolation from a previous session. Recovery is available.");
}

void Lockdown::tick() {
    bool autoRecover = false;
    time_t when = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        bool needsRecovery = st_.networkIsolated || st_.containedProcesses > 0 || st_.pendingRecovery;
        if (!needsRecovery || st_.autoRecoverAt == 0) return;
        if (nowEpoch() >= st_.autoRecoverAt) {
            autoRecover = true;
            when = st_.autoRecoverAt;
        }
    }
    if (autoRecover) {
        std::wstring e;
        if (log_) log_->add(Sev::Alert, L"lockdown", L"Safety timeout reached",
                            L"Lockdown auto-recovery triggered at " + stampOf(when) +
                                L" to prevent a permanent network outage.");
        recover(e);
        autoRecovered_ = true;
    }
}

} // namespace sn
