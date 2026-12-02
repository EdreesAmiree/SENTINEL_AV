// SENTINEL - shared data model between engine (worker threads) and UI
#pragma once
#include "../core/crypto.h"
#include "../core/log.h"
#include <vector>
#include <string>

namespace sn {

struct ProcInfo {
    DWORD pid = 0;
    DWORD ppid = 0;
    std::wstring name;
    std::wstring path;
    double cpu = 0.0;          // percent of total machine CPU
    uint64_t rss = 0;          // working set bytes
    uint64_t writeBytes = 0;   // delta of write transfer since last sample
    SigState sig = SigState::Unknown;
    std::wstring signer;
    uint64_t startTime = 0;    // FILETIME ticks
    int risk = 0;              // 0..100 heuristic score
    std::vector<std::wstring> reasons;
    int tcpConns = 0;          // established connections
    int listening = 0;         // listening sockets
    bool suspended = false;
    bool accessLimited = false; // could not open full handle (protected process)

    std::wstring reasonsText() const;
    std::wstring startText() const;
};

struct NetConn {
    std::wstring proto;     // TCP / UDP
    std::wstring local;     // "10.0.0.5:443"
    std::wstring remote;    // "93.184.216.34:443" or "*:*"
    USHORT lport = 0;
    USHORT rport = 0;
    std::wstring state;     // ESTABLISHED / LISTEN / ...
    DWORD pid = 0;
    std::wstring proc;
    std::wstring path;
    int risk = 0;
    std::wstring note;
    bool external = false;  // remote address is non-loopback
};

struct StartupEntry {
    std::wstring type;      // "Run (HKLM)", "Startup Folder", "Scheduled Task", "Service"
    std::wstring name;
    std::wstring command;
    std::wstring exePath;
    std::wstring publisher;
    SigState sig = SigState::Unknown;
    bool enabled = true;
    bool disabledByUs = false;
    std::wstring id;        // opaque action handle
    int risk = 0;
    std::wstring note;
};

struct ScanFinding {
    std::wstring file;
    uint64_t size = 0;
    std::wstring sha256;
    SigState sig = SigState::Unknown;
    std::wstring signer;
    std::wstring verdict;   // Malicious (local DB) / Suspicious location / Clean / Scan error
    int severity = 0;       // 0 clean, 1 informational, 2 suspicious, 3 malicious
    std::wstring detail;
    std::wstring defender;
};

struct RansomStatus {
    int protectedDirs = 0;
    int watchersActive = 0;
    int eventsInWindow = 0;
    int writes = 0, renames = 0, deletes = 0, newExt = 0;
    time_t lastEvent = 0;
    time_t lastAlert = 0;
    std::wstring lastAlertText;
    double ratePerSec = 0.0;
    bool elevatedMonitoring = false;
    int canaries = 0;
    std::wstring lastFile;
};

struct Notification {
    Sev sev = Sev::Info;
    std::wstring title;
    std::wstring detail;
    bool balloon = false;
};

struct AlertRecord {
    time_t ts = 0;
    Sev sev = Sev::Alert;
    std::wstring module;
    std::wstring title;
    std::wstring detail;
    bool acknowledged = false;
};

struct LockdownStatus {
    bool networkIsolated = false;
    time_t startedAt = 0;
    time_t autoRecoverAt = 0;
    int containedProcesses = 0;
    int terminatedProcesses = 0;
    std::wstring lastAction;
    std::vector<DWORD> containedPids;
    std::wstring evidencePath;
    bool pendingRecovery = false;  // state file found at startup
};

} // namespace sn
