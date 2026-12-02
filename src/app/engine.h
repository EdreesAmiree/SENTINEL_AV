// SENTINEL - application engine: owns modules, worker threads, alerting
#pragma once
#include "../app/model.h"
#include "../core/config.h"
#include "../core/crypto.h"
#include "../core/firewall.h"
#include "../core/log.h"
#include "../modules/lockdown.h"
#include "../modules/network.h"
#include "../modules/process.h"
#include "../modules/ransomware.h"
#include "../modules/scanner.h"
#include "../modules/startup.h"
#include <thread>
#include <atomic>
#include <deque>
#include <functional>
#include <set>

namespace sn {

class Engine {
public:
    bool init();
    void start();
    void shutdown();

    Config& config() { return cfg_; }
    EventLog& log() { return log_; }
    ProcessMonitor& procs() { return procs_; }
    NetworkMonitor& net() { return net_; }
    RansomEngine& ransom() { return ransom_; }
    StartupInspector& startup() { return startup_; }
    Scanner& scanner() { return scanner_; }
    Lockdown& lockdown() { return lockdown_; }
    Firewall& firewall() { return fw_; }
    HashDb& hashDb() { return hashDb_; }

    // alerting: logs + records + queues a UI notification
    void raise(Sev sev, const std::wstring& module, const std::wstring& title, const std::wstring& detail,
               bool balloon = false);
    std::vector<AlertRecord> alerts() const;
    size_t alertCount() const;
    void clearAlerts();

    bool drainNotifications(std::vector<Notification>& out);

    // process actions (with logging + protection checks)
    bool suspendPid(DWORD pid, std::wstring& err);
    bool resumePid(DWORD pid, std::wstring& err);
    bool terminatePid(DWORD pid, std::wstring& err);

    // settings side effects
    void applySettings();
    bool setAutostart(bool on, std::wstring& err);
    bool autostartEnabled() const;

    // startup inspector refresh in background
    void refreshStartup(bool deep);
    int startupState() const { return startupState_; }  // 0 idle, 1 running, 2 done

    void setProtectionPaused(bool paused);
    bool protectionPaused() const { return paused_; }

    bool elevated() const { return isElevated(); }
    std::wstring uptimeText() const;

    // dashboard aggregates
    struct Stats {
        size_t processCount = 0;
        size_t highRiskProcesses = 0;
        size_t connectionCount = 0;
        int establishedExternal = 0;
        int listening = 0;
        size_t startupEntries = 0;
        int startupHighRisk = 0;
        size_t alerts24h = 0;
        size_t totalEvents = 0;
        RansomStatus ransom;
        LockdownStatus lockdown;
        time_t lastEvent = 0;
        std::wstring lastEventTitle;
        bool firewallOn = false;
        int protectedDirs = 0;
        size_t hashDbEntries = 0;
    };
    Stats stats() const;

private:
    void monitorLoop();
    void evaluateProcessAlerts();
    void onRansomAlert(Sev sev, const std::wstring& title, const std::wstring& detail);
    void autoContainFromRansom();

    Config cfg_;
    EventLog log_;
    HashDb hashDb_;
    Firewall fw_;
    ProcessMonitor procs_;
    NetworkMonitor net_;
    RansomEngine ransom_;
    StartupInspector startup_;
    Scanner scanner_;
    Lockdown lockdown_;

    std::thread monitor_;
    std::thread startupThread_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> paused_{false};
    std::atomic<int> startupState_{0};

    mutable std::mutex mu_;
    std::vector<AlertRecord> alerts_;
    std::deque<Notification> notifications_;
    std::set<std::wstring> alertedProcKeys_;
    time_t startedAt_ = 0;
};

} // namespace sn
