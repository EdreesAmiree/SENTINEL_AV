// SENTINEL - append-only security event log (JSONL, crash resistant)
#pragma once
#include "util.h"
#include <deque>

namespace sn {

enum class Sev { Info = 0, Warn = 1, Alert = 2, Critical = 3 };
inline const wchar_t* sevName(Sev s) {
    switch (s) {
        case Sev::Info: return L"INFO";
        case Sev::Warn: return L"WARN";
        case Sev::Alert: return L"ALERT";
        default: return L"CRITICAL";
    }
}

struct Event {
    time_t ts = 0;
    Sev sev = Sev::Info;
    std::wstring module;
    std::wstring title;
    std::wstring detail;
};

class EventLog {
public:
    void init();
    void add(Sev sev, const std::wstring& module, const std::wstring& title, const std::wstring& detail = L"");
    std::vector<Event> recent(size_t n) const;
    size_t countSince(time_t t, Sev minSev = Sev::Info) const;
    size_t total() const { return total_; }
    void clearAll();
    std::wstring filePath() const { return joinPath(dataDir(), L"events.jsonl"); }

private:
    void loadTail(size_t maxLines);
    void rotateIfNeeded();
    mutable std::mutex mu_;
    std::deque<Event> ring_;
    size_t total_ = 0;
    bool inited_ = false;
};

} // namespace sn
