#include "engine.h"
#include <algorithm>
#include <set>

namespace sn {

bool Engine::init() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    cfg_.load();
    cfg_.save();
    log_.init();
    hashDb_.reload();
    startedAt_ = nowEpoch();

    lockdown_.init(&cfg_, &log_, &procs_, &net_, &fw_, &ransom_);
    lockdown_.setNotifier([this](Sev s, const std::wstring& t, const std::wstring& d) {
        std::lock_guard<std::mutex> lk(mu_);
        notifications_.push_back(Notification{ s, t, d, true });
    });
    lockdown_.adoptPendingState();

    raise(Sev::Info, L"core", L"SENTINEL started",
          wfmt(L"%s on %s. Elevation: %s. %d protected director%s monitored.", L"build 1.0.0", computerName().c_str(),
               isElevated() ? L"administrator" : L"standard user", (int)cfg_.protectedDirs.size(),
               cfg_.protectedDirs.size() == 1 ? L"y" : L"ies"),
          false);
    return true;
}

void Engine::start() {
    ransom_.start(cfg_.protectedDirs, cfg_,
                  [this](Sev s, const std::wstring& t, const std::wstring& d) { onRansomAlert(s, t, d); });
    procs_.collect();
    stop_ = false;
    monitor_ = std::thread([this] { monitorLoop(); });
}

void Engine::shutdown() {
    stop_ = true;
    if (monitor_.joinable()) monitor_.join();
    ransom_.stop();
    scanner_.cancel();
    if (startupThread_.joinable()) startupThread_.join();
    log_.add(Sev::Info, L"core", L"SENTINEL stopped", L"Clean shutdown requested by user.");
}

// ---------------------------------------------------------------------------
void Engine::raise(Sev sev, const std::wstring& module, const std::wstring& title, const std::wstring& detail,
                   bool balloon) {
    log_.add(sev, module, title, detail);
    if ((int)sev >= (int)Sev::Warn) {
        std::lock_guard<std::mutex> lk(mu_);
        AlertRecord a;
        a.ts = nowEpoch();
        a.sev = sev;
        a.module = module;
        a.title = title;
        a.detail = detail;
        alerts_.push_back(a);
        if (alerts_.size() > 300) alerts_.erase(alerts_.begin(), alerts_.begin() + 100);
        notifications_.push_back(Notification{ sev, title, detail, balloon || sev == Sev::Critical });
    }
}

std::vector<AlertRecord> Engine::alerts() const {
    std::lock_guard<std::mutex> lk(mu_);
    return alerts_;
}

size_t Engine::alertCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    return alerts_.size();
}

void Engine::clearAlerts() {
    std::lock_guard<std::mutex> lk(mu_);
    alerts_.clear();
}

bool Engine::drainNotifications(std::vector<Notification>& out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (notifications_.empty()) return false;
    while (!notifications_.empty()) {
        out.push_back(notifications_.front());
        notifications_.pop_front();
    }
    return true;
}

// ---------------------------------------------------------------------------
void Engine::onRansomAlert(Sev sev, const std::wstring& title, const std::wstring& detail) {
    raise(sev, L"ransom", title, detail, true);
    if (cfg_.autoContain()) autoContainFromRansom();
}

void Engine::autoContainFromRansom() {
    // Attribution strategy, in order of strength:
    //   1. highest write volume since the last sample (GetProcessIoCounters)
    //   2. otherwise recently started, unsigned, user-writable processes by risk score
    // Step 2 exists because IO counters can be unavailable or zero (some VMs, Wine,
    // restricted handles) - containment must not silently depend on one metric.
    // Only unsigned, non-critical, user-writable binaries are ever auto-suspended,
    // and suspension is fully reversible and logged.
    auto writers = procs_.topWriters(6);
    auto snap = procs_.snapshot();
    if (snap.empty()) return;

    uint64_t nowFt = 0;
    {
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        nowFt = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    }

    struct Cand {
        ProcInfo p;
        uint64_t bytes = 0;
        int score = 0;
    };
    std::vector<Cand> cands;
    for (auto& p : snap) {
        if (ProcessMonitor::isProtected(p.pid, p.name, p.path)) continue;
        if (p.sig == SigState::Verified) continue;          // never auto-suspend signed software
        if (!pathLooksWritable(p.path)) continue;           // only user-writable locations
        if (ProcessMonitor::manuallyResumedRecently(p.pid)) continue;   // user released it: respect that

        uint64_t bytes = 0;
        for (auto& [pid, b] : writers)
            if (pid == p.pid) bytes = b;

        bool recent = p.startTime > 0 && nowFt > p.startTime &&
                      (nowFt - p.startTime) < 30ull * 60ull * 10000000ull;   // started < 30 min ago

        int score = p.risk;
        if (bytes > 0) score += 40;
        if (recent) score += 10;
        if (p.risk < 25 && bytes == 0) continue;            // need at least some evidence
        cands.push_back(Cand{ p, bytes, score });
    }
    if (cands.empty()) return;
    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) { return a.score > b.score; });
    if (cands.size() > 3) cands.resize(3);

    for (auto& c : cands) {
        std::wstring err;
        if (ProcessMonitor::suspendProcess(c.p.pid, err)) {
            raise(Sev::Critical, L"ransom",
                  L"Auto-contained process",
                  wfmt(L"%s (PID %lu, risk %d%s) suspended after rapid file activity was detected. "
                       L"Attribution is heuristic - review it before terminating, and resume it if it is "
                       L"innocent.",
                       c.p.name.c_str(), c.p.pid, c.p.risk,
                       c.bytes > 0 ? (L", " + formatBytes(c.bytes) + L" written").c_str() : L""),
                  true);
        }
    }
}

// ---------------------------------------------------------------------------
void Engine::evaluateProcessAlerts() {
    int thr = cfg_.riskAlertThreshold();
    auto snap = procs_.snapshot();
    for (auto& p : snap) {
        if (p.risk < thr) continue;
        std::wstring key = wfmt(L"%lu|", p.pid) + p.path;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (alertedProcKeys_.count(key)) continue;
            alertedProcKeys_.insert(key);
            if (alertedProcKeys_.size() > 4000) alertedProcKeys_.clear();
        }
        raise(Sev::Alert, L"process", L"Suspicious process detected",
              wfmt(L"%s (PID %lu, parent %lu): risk %d - %s", p.name.c_str(), p.pid, p.ppid, p.risk,
                   p.reasonsText().c_str()),
              true);
    }
}

void Engine::monitorLoop() {
    uint64_t lastNet = 0, lastStartup = 0, lastIdle = 0;
    while (!stop_) {
        uint64_t now = GetTickCount64();
        if (!paused_) {
            procs_.collect();
            evaluateProcessAlerts();

            if (cfg_.monitorNetwork() && now - lastNet >= (uint64_t)cfg_.netIntervalMs()) {
                lastNet = now;
                net_.collect(ProcessMonitor::pidNameMap());
            }
            ransom_.tick();
            lockdown_.tick();

            // background refresh of persistence inventory (slow: tasks + services)
            if (now - lastStartup >= 120000 && startupState_ == 0) {
                lastStartup = now;
                refreshStartup(true);
            }
        }
        (void)lastIdle;

        // sleep in small slices so shutdown is prompt
        for (int i = 0; i < 10 && !stop_; ++i) Sleep((DWORD)std::max(20, cfg_.procIntervalMs() / 10));
    }
}

// ---------------------------------------------------------------------------
bool Engine::suspendPid(DWORD pid, std::wstring& err) {
    bool ok = ProcessMonitor::suspendProcess(pid, err);
    if (ok) raise(Sev::Warn, L"process", L"Process suspended",
                  wfmt(L"PID %lu was suspended by the operator.", pid));
    else raise(Sev::Warn, L"process", L"Suspend failed", wfmt(L"PID %lu: %s", pid, err.c_str()));
    return ok;
}

bool Engine::resumePid(DWORD pid, std::wstring& err) {
    bool ok = ProcessMonitor::resumeProcess(pid, err);
    if (ok) raise(Sev::Info, L"process", L"Process resumed", wfmt(L"PID %lu resumed.", pid));
    return ok;
}

bool Engine::terminatePid(DWORD pid, std::wstring& err) {
    ProcInfo p = procs_.find(pid);
    bool ok = ProcessMonitor::terminateProcess(pid, err);
    if (ok)
        raise(Sev::Alert, L"process", L"Process terminated",
              wfmt(L"%s (PID %lu) terminated by the operator.", p.name.c_str(), pid));
    else
        raise(Sev::Warn, L"process", L"Termination failed", wfmt(L"PID %lu: %s", pid, err.c_str()));
    return ok;
}

// ---------------------------------------------------------------------------
void Engine::applySettings() {
    cfg_.save();
    ransom_.start(cfg_.protectedDirs, cfg_,
                  [this](Sev s, const std::wstring& t, const std::wstring& d) { onRansomAlert(s, t, d); });
    raise(Sev::Info, L"settings", L"Configuration applied",
          wfmt(L"Process interval %d ms, %d protected director%s, auto-contain %s.", cfg_.procIntervalMs(),
               (int)cfg_.protectedDirs.size(), cfg_.protectedDirs.size() == 1 ? L"y" : L"ies",
               cfg_.autoContain() ? L"on" : L"off"));
}

bool Engine::setAutostart(bool on, std::wstring& err) {
    const wchar_t* runKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (on) {
        std::wstring cmd = L"\"" + exePath() + L"\" --minimized";
        if (!regWriteString(HKEY_CURRENT_USER, runKey, L"SENTINEL", cmd)) {
            err = L"Could not write the Run key.";
            return false;
        }
    } else {
        regDeleteValue(HKEY_CURRENT_USER, runKey, L"SENTINEL");
    }
    cfg_.set(L"start_with_windows", on);
    cfg_.save();
    raise(Sev::Info, L"settings", on ? L"Start with Windows enabled" : L"Start with Windows disabled",
          L"HKCU\\" + std::wstring(runKey) + L"\\SENTINEL");
    return true;
}

bool Engine::autostartEnabled() const {
    std::wstring v;
    return regReadString(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"SENTINEL", v);
}

void Engine::setProtectionPaused(bool paused) {
    paused_ = paused;
    raise(paused ? Sev::Warn : Sev::Info, L"core",
          paused ? L"Monitoring paused" : L"Monitoring resumed",
          paused ? L"The operator paused background monitoring." : L"Background monitoring is running again.");
}

std::wstring Engine::uptimeText() const {
    long d = (long)(nowEpoch() - startedAt_);
    if (d < 60) return wfmt(L"%lds", d);
    if (d < 3600) return wfmt(L"%ldm %lds", d / 60, d % 60);
    return wfmt(L"%ldh %ldm", d / 3600, (d % 3600) / 60);
}

void Engine::refreshStartup(bool deep) {
    if (startupState_ == 1) return;
    if (startupThread_.joinable()) startupThread_.join();
    startupState_ = 1;
    startupThread_ = std::thread([this, deep] {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        startup_.collect(deep);
        CoUninitialize();
        startupState_ = 2;
    });
}

Engine::Stats Engine::stats() const {
    Stats s;
    auto snap = procs_.snapshot();
    s.processCount = snap.size();
    for (auto& p : snap) if (p.risk >= cfg_.riskAlertThreshold()) ++s.highRiskProcesses;
    s.connectionCount = net_.count();
    s.establishedExternal = net_.establishedExternal();
    s.listening = net_.listeningCount();
    auto st = startup_.snapshot();
    s.startupEntries = st.size();
    for (auto& e : st) if (e.risk >= 60) ++s.startupHighRisk;
    time_t dayAgo = nowEpoch() - 86400;
    s.alerts24h = log_.countSince(dayAgo, Sev::Warn);
    s.totalEvents = log_.total();
    s.ransom = ransom_.status();
    s.lockdown = lockdown_.status();
    s.protectedDirs = (int)cfg_.protectedDirs.size();
    s.hashDbEntries = hashDb_.size();
    bool fwOn = false;
    std::wstring e;
    s.firewallOn = fw_.firewallEnabledAllProfiles(fwOn, e) && fwOn;
    auto evs = log_.recent(1);
    if (!evs.empty()) {
        s.lastEvent = evs[0].ts;
        s.lastEventTitle = evs[0].title;
    }
    return s;
}

} // namespace sn
