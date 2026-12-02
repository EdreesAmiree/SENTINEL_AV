// SENTINEL - file / executable scanner (SHA-256, signatures, local hash DB, Defender)
#pragma once
#include "../app/model.h"
#include "../core/crypto.h"
#include "../core/log.h"
#include <thread>
#include <atomic>

namespace sn {

class Scanner {
public:
    struct Progress {
        int scanned = 0;
        int found = 0;
        int malicious = 0;
        int suspicious = 0;
        bool done = true;
        bool cancelled = false;
        std::wstring current;
        std::wstring error;
        std::wstring target;
    };

    ~Scanner();
    void scan(std::vector<std::wstring> targets, bool recurse, bool useDefender, HashDb* db, EventLog* log);
    void cancel();
    bool busy() const { return busy_; }
    Progress progress() const;
    std::vector<ScanFinding> findings() const;
    void clearFindings();

    static std::wstring findDefender();
    static bool defenderScan(const std::wstring& file, int& exitCode, std::wstring& output);

private:
    void run();
    void scanOne(const std::wstring& path);
    void walk(const std::wstring& dir, int depth);

    std::thread th_;
    std::atomic<bool> busy_{false};
    std::atomic<bool> stop_{false};
    HashDb* db_ = nullptr;
    EventLog* log_ = nullptr;
    bool useDefender_ = false;
    bool recurse_ = true;
    std::vector<std::wstring> targets_;

    mutable std::mutex mu_;
    std::vector<ScanFinding> findings_;
    Progress prog_;
};

} // namespace sn
