// SENTINEL - ransomware behaviour engine (ReadDirectoryChangesW + sliding window)
//
// Design notes / honest limits:
//  * A user-mode file watcher observes *effects*, not intent. It cannot intercept a
//    write before it lands - that requires a minifilter driver, which SENTINEL
//    deliberately does not install. Containment is process-level (suspend/terminate)
//    applied as fast as the watcher can attribute a suspect.
//  * ReadDirectoryChangesW does not report the modifying PID, so attribution uses a
//    write-volume heuristic over the process table (documented in the UI).
#pragma once
#include "../app/model.h"
#include "../core/config.h"
#include <functional>
#include <deque>
#include <memory>   // std::unique_ptr (watcher handles)
#include <thread>

namespace sn {

class RansomEngine {
public:
    using AlertFn = std::function<void(Sev, const std::wstring&, const std::wstring&)>;
    ~RansomEngine();

    void start(const std::vector<std::wstring>& dirs, const Config& cfg, AlertFn alert);
    void stop();

    RansomStatus status() const;
    void tick();   // periodic evaluation; must be called even when no events arrive
    std::vector<std::wstring> dirs() const;
    int canaryCount() const;
    bool running() const { return running_; }

private:
    struct Ev {
        uint64_t tick = 0;
        int kind = 0;   // 1 = write/create, 2 = rename, 3 = delete, 4 = new/ext-changed
        std::wstring name;
    };
    struct Watcher {
        std::wstring dir;
        std::wstring canary;
        std::wstring error;
        std::atomic<bool> stop{false};
        std::thread th;
        int events = 0;
    };

    void watchLoop(Watcher* w);
    void onEvents(Watcher* w, std::vector<Ev>& evs);
    void evaluateLocked();
    void createCanary(Watcher* w);

    mutable std::mutex mu_;
    std::vector<std::unique_ptr<Watcher>> watchers_;
    std::deque<Ev> window_;
    uint64_t totalEvents_ = 0;
    time_t lastAlert_ = 0;
    int suppressed_ = 0;
    time_t lastEvaluateTick_ = 0;
    std::wstring lastAlertText_;
    std::wstring lastFile_;
    int winSec_ = 10, thrW_ = 180, thrR_ = 70, thrD_ = 60;
    bool canaryOn_ = true;
    bool running_ = false;
    uint64_t lastAlertTick_ = 0;
    AlertFn alert_;
};

} // namespace sn
